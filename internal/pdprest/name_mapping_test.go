package pdprest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

func TestGreenplumNameMappingHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/"
	raw, err := os.ReadFile(root + "requestprocessor/surrogate_http.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Snapshot           string
		NameTransformation bool
		Cases              []struct {
			Name, Path, Body, Caller string
			Expected                 struct {
				Status      int
				ContentType string
				JSON        any
			}
		}
	}
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != 6 {
		t.Fatal("unexpected number of real HTTP comparisons")
	}
	policies, err := os.ReadFile(root + fixture.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	store, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{NameTransformation: fixture.NameTransformation})
	if err != nil {
		t.Fatal(err)
	}
	if err = store.InstallDocuments(policystore.Documents{Policies: policies}); err != nil {
		t.Fatal(err)
	}
	h, err := New(store, "gpdb_dev", func(r *http.Request) string { return r.Header.Get("X-Probe-Caller") }, map[string][]string{"gpdb_dev": {"delegate"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			req := httptest.NewRequest("POST", tc.Path, strings.NewReader(tc.Body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Probe-Caller", tc.Caller)
			res := httptest.NewRecorder()
			h.ServeHTTP(res, req)
			var got any
			if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if res.Code != tc.Expected.Status || res.Header().Get("Content-Type") != tc.Expected.ContentType || !reflect.DeepEqual(got, tc.Expected.JSON) {
				t.Fatalf("HTTP %d: %s", res.Code, res.Body)
			}
		})
	}
}
