package pdprest

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/policystore"
)

func TestGreenplumWordBoundaryPrincipals(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestprocessor/word-boundary", "http.json", 16, false)
}

func TestGreenplumWrappedBranchPrincipals(t *testing.T) {
	for _, suite := range []string{"http.json", "http-1.json", "http-2.json", "http-3.json"} {
		t.Run(suite, func(t *testing.T) {
			compareEmbeddedHTTP(t, "../../testdata/greenplum/requestprocessor/lookbehind-limits", suite, 1, false)
		})
	}
}

func TestGreenplumPrincipalCaseLocaleHTTP(t *testing.T) {
	root := "../../testdata/greenplum/requestprocessor/name-locale"
	for _, profile := range []struct{ language, fixture string }{
		{"root", "en"}, {"en-US", "en"}, {"tr-TR", "tr"}, {"az-AZ", "tr"}, {"lt-LT", "lt"},
	} {
		t.Run(profile.language, func(t *testing.T) {
			compareConfiguredEmbeddedHTTP(t, root, "http-"+profile.fixture+".json", 20, false, policystore.Options{NameCaseLocale: profile.language})
		})
	}
	if _, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{NameCaseLocale: "invalid!"}); err == nil {
		t.Fatal("accepted invalid name case locale")
	}
}

func TestGreenplumUTF16PrincipalHTTP(t *testing.T) {
	root := "../../testdata/greenplum/requestprocessor/utf16_principals"
	for _, suite := range []struct {
		name string
		size int
	}{{"http.json", 161}, {"mapped-http.json", 9}, {"store-http.json", 32}, {"additional-http.json", 63}} {
		t.Run(suite.name, func(t *testing.T) {
			checkEmbeddedHTTP(t, root, suite.name, suite.size)
		})
	}
}
func checkEmbeddedHTTP(t *testing.T, root, suite string, want int) {
	t.Helper()
	compareEmbeddedHTTP(t, root, suite, want, os.Getenv("GP6_STRICT_ACCEPTANCE") != "1")
}

func embeddedResponseTree(t *testing.T, raw []byte) any {
	t.Helper()
	safe, err := jtext.ShieldJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(safe) {
		t.Fatalf("invalid JSON response: %s", raw)
	}
	// Policy IDs and versions are Java longs. Decoding through float64
	// would make two adjacent integers above 2^53 compare equal.
	decoder := json.NewDecoder(bytes.NewReader(safe))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestEmbeddedResponseLongPolicyNumbers(t *testing.T) {
	for _, pair := range [][2]string{
		{"9007199254740992", "9007199254740993"},
		{"9223372036854775806", "9223372036854775807"},
	} {
		first := embeddedResponseTree(t, []byte(`{"id":`+pair[0]+`,"version":`+pair[1]+`}`))
		reordered := embeddedResponseTree(t, []byte(`{"version":`+pair[1]+`,"id":`+pair[0]+`}`))
		other := embeddedResponseTree(t, []byte(`{"id":`+pair[1]+`,"version":`+pair[0]+`}`))
		if !reflect.DeepEqual(first, reordered) || reflect.DeepEqual(first, other) {
			t.Fatalf("incorrect comparison of policy numbers %v", pair)
		}
	}
}

func compareEmbeddedHTTP(t *testing.T, root, suite string, want int, allowGoOverrides bool) {
	t.Helper()
	compareConfiguredEmbeddedHTTP(t, root, suite, want, allowGoOverrides, policystore.Options{})
}

func compareConfiguredEmbeddedHTTP(t *testing.T, root, suite string, want int, allowGoOverrides bool, options policystore.Options) {
	t.Helper()
	read := func(file string) []byte {
		t.Helper()
		if file == "" {
			return nil
		}
		data, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(file, ".gz") {
			stream, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			data, err = io.ReadAll(stream)
			if err != nil {
				t.Fatal(err)
			}
		}
		return data
	}
	var f struct {
		Snapshot, RolesFile, UserStoreFile, TagsFile                string
		NameTransformation, UseRangerGroups, ConvertEmailToUsername bool
		Cases                                                       []struct {
			Name, Path, Caller, Body string
			Expected                 fixtureReply
			ExpectedGo               *fixtureReply
		}
	}
	if err := json.Unmarshal(read(suite), &f); err != nil || len(f.Cases) != want {
		t.Fatalf("fixture: %d cases, %v", len(f.Cases), err)
	}
	if f.Snapshot == "" {
		f.Snapshot = "policies.json"
	}
	probes := fixtureScriptProbes(t, read(f.Snapshot), read(f.RolesFile))
	options.NameTransformation, options.UseRangerGroups, options.ConvertEmailToUsername = f.NameTransformation, f.UseRangerGroups, f.ConvertEmailToUsername
	options.CacheFile = filepath.Join(t.TempDir(), "cache.json")
	for _, phase := range []string{"install", "restore"} {
		store, err := policystore.NewWithOptions("gpdb_dev", options)
		if err != nil {
			t.Fatal(err)
		}
		if phase == "restore" {
			err = store.RestoreCache()
		} else {
			err = store.InstallDocuments(policystore.Documents{Policies: read(f.Snapshot), Roles: read(f.RolesFile), UserStore: read(f.UserStoreFile), Tags: read(f.TagsFile)})
		}
		if err != nil {
			t.Fatal(err)
		}
		handler, err := New(store, "gpdb_dev", func(r *http.Request) string { return r.Header.Get("X-Probe-Caller") }, map[string][]string{"gpdb_dev": {"delegate"}})
		if err != nil {
			t.Fatal(err)
		}
		mismatches, overrides, blocked := 0, 0, 0
		for _, c := range f.Cases {
			req := httptest.NewRequest("POST", c.Path, strings.NewReader(c.Body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Probe-Caller", c.Caller)
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			expected := c.Expected
			if c.ExpectedGo != nil && allowGoOverrides {
				overrides++
				expected = *c.ExpectedGo
			}
			if replacement, ok := probes.expected(t, c.Path, c.Body, c.Expected); ok {
				expected = replacement
				blocked++
			}
			if res.Code != expected.Status || res.Header().Get("Content-Type") != expected.ContentType || !reflect.DeepEqual(embeddedResponseTree(t, res.Body.Bytes()), embeddedResponseTree(t, expected.JSON)) {
				mismatches++
				t.Errorf("%s/%s: HTTP %d %s %s, expected HTTP %d %s %s", phase, c.Name, res.Code, res.Header().Get("Content-Type"), res.Body.Bytes(), expected.Status, expected.ContentType, expected.JSON)
			}
		}
		t.Logf("%s: %d requests, %d matched the selected expectation, %d mismatches, %d legacy overrides, %d JavaScript denials", phase, len(f.Cases), len(f.Cases)-mismatches, mismatches, overrides, blocked)
	}
}
