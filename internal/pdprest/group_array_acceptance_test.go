package pdprest

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

// The ordinary run detects new discrepancies. GP6_STRICT_ACCEPTANCE=1 additionally
// requires every HTTP response to match Ranger, including the documented gaps.
func TestGroupArrayAcceptance(t *testing.T) {
	const dir = "../../testdata/greenplum/requestscripts/group-array-acceptance"
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	type reply struct {
		Status      int
		ContentType string
		JSON        map[string]any
	}
	var fixture struct {
		Snapshot string
		Cases    []struct {
			Name, Path, Caller, Body string
			Expected                 reply
		}
	}
	if err := json.Unmarshal(read("http.json"), &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != 70 {
		t.Fatalf("incomplete fixture: %d cases", len(fixture.Cases))
	}
	seen := make(map[string]bool)
	for _, tc := range fixture.Cases {
		if tc.Name == "" || seen[tc.Name] || tc.Expected.ContentType != "application/json" || tc.Expected.JSON == nil {
			t.Fatalf("missing or duplicate Java observation: %q", tc.Name)
		}
		seen[tc.Name] = true
	}
	strict := os.Getenv("GP6_STRICT_ACCEPTANCE") == "1"
	known := make(map[string]bool)
	if !strict {
		for _, line := range strings.Split(strings.TrimSpace(string(read("known-differences.tsv"))), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				fields := strings.Split(line, "\t")
				if len(fields) != 4 || !seen[fields[0]] || known[line] {
					t.Fatalf("invalid or duplicate known discrepancy: %s", line)
				}
				known[line] = true
			}
		}
	}
	label := func(r reply) string {
		if v, ok := r.JSON["decision"].(string); ok {
			return fmt.Sprintf("%d/%s", r.Status, v)
		}
		return fmt.Sprintf("%d/%v", r.Status, r.JSON["code"])
	}
	opts := policystore.Options{CacheFile: filepath.Join(t.TempDir(), "cache.json")}
	for _, phase := range []string{"install", "restore"} {
		t.Run(phase, func(t *testing.T) {
			store, err := policystore.NewWithOptions("gpdb_dev", opts)
			if err != nil {
				t.Fatal(err)
			}
			if phase == "install" {
				err = store.InstallDocuments(policystore.Documents{Policies: read(fixture.Snapshot)})
			} else {
				err = store.RestoreCache()
			}
			if err != nil {
				t.Fatalf("could not evaluate the corpus: %v", err)
			}
			handler, err := New(store, "gpdb_dev", func(r *http.Request) string {
				return r.Header.Get("X-Probe-Caller")
			}, map[string][]string{"gpdb_dev": {"delegate"}})
			if err != nil {
				t.Fatal(err)
			}
			var differences []string
			matchingDecisions, matchingErrorResponses := 0, 0
			for _, tc := range fixture.Cases {
				req := httptest.NewRequest(http.MethodPost, tc.Path, strings.NewReader(tc.Body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Probe-Caller", tc.Caller)
				res := httptest.NewRecorder()
				handler.ServeHTTP(res, req)
				got := reply{Status: res.Code, ContentType: res.Header().Get("Content-Type")}
				if err := json.Unmarshal(res.Body.Bytes(), &got.JSON); err != nil {
					t.Errorf("%s invalid JSON %q: %v", tc.Name, res.Body.Bytes(), err)
				}
				if reflect.DeepEqual(got, tc.Expected) {
					if tc.Expected.Status == http.StatusOK {
						matchingDecisions++
					} else {
						matchingErrorResponses++
					}
					continue
				}
				raw, err := json.Marshal(got)
				if err != nil {
					t.Fatal(err)
				}
				gap := strings.Join([]string{tc.Name, label(tc.Expected), label(got), fmt.Sprintf("%x", sha256.Sum256(raw))}, "\t")
				differences = append(differences, gap)
				if !strict && !known[gap] {
					t.Errorf("new discrepancy %s: Java=%+v Go=%+v", tc.Name, tc.Expected, got)
				}
			}
			slices.Sort(differences)
			for _, gap := range differences {
				t.Logf("DIFF\t%s", gap)
			}
			t.Logf("%d requests: %d matching decisions, %d matching error responses, %d discrepancies", len(fixture.Cases), matchingDecisions, matchingErrorResponses, len(differences))
			if strict && len(differences) != 0 {
				t.Errorf("strict acceptance requires zero discrepancies; observed %d", len(differences))
			}
		})
	}
}
