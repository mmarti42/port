package pdprest

import (
	"encoding/json"
	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/policystore"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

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
	read := func(file string) []byte {
		t.Helper()
		if file == "" {
			return nil
		}
		data, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	// Compare the complete response while retaining distinct Java ACL map keys.
	tree := func(raw []byte) any {
		t.Helper()
		safe, err := jtext.ShieldJSON(raw)
		if err != nil {
			t.Fatal(err)
		}
		var value any
		if err := json.Unmarshal(safe, &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	type response struct {
		Status      int
		ContentType string
		JSON        json.RawMessage
	}
	var f struct {
		Snapshot, RolesFile, UserStoreFile, TagsFile                string
		NameTransformation, UseRangerGroups, ConvertEmailToUsername bool
		Cases                                                       []struct {
			Name, Path, Caller, Body string
			Expected                 response
			ExpectedGo               *response
		}
	}
	if err := json.Unmarshal(read(suite), &f); err != nil || len(f.Cases) != want {
		t.Fatalf("fixture: %d cases, %v", len(f.Cases), err)
	}
	options := policystore.Options{NameTransformation: f.NameTransformation, UseRangerGroups: f.UseRangerGroups, ConvertEmailToUsername: f.ConvertEmailToUsername, CacheFile: filepath.Join(t.TempDir(), "cache.json")}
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
		for _, c := range f.Cases {
			req := httptest.NewRequest("POST", c.Path, strings.NewReader(c.Body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Probe-Caller", c.Caller)
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			expected := c.Expected
			if c.ExpectedGo != nil {
				expected = *c.ExpectedGo
			}
			if res.Code != expected.Status || res.Header().Get("Content-Type") != expected.ContentType || !reflect.DeepEqual(tree(res.Body.Bytes()), tree(expected.JSON)) {
				t.Fatalf("%s/%s: HTTP %d %s, expected %s", phase, c.Name, res.Code, res.Body.Bytes(), expected.JSON)
			}
		}
	}
}
