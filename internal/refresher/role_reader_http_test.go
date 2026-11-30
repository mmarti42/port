package refresher

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/pdprest"
	"github.com/mmarti42/port/internal/policystore"
)

func TestRoleReaderThroughEmbeddedHTTP(t *testing.T) {
	checkRoleReaderHTTP(t, "role-reader")
}

func TestRoleMetadataThroughEmbeddedHTTP(t *testing.T) {
	checkRoleReaderHTTP(t, "role-option")
}

func checkRoleReaderHTTP(t *testing.T, fixture string) {
	t.Helper()
	read := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile("../../testdata/greenplum/" + path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	policy := bytes.Replace(read("file-user-order/policies.json"), []byte(`"retriever_1_api": "attrName=_emailAddress,dataFile={FILE}"`), []byte(`"retriever_1_role": "attrName=_emailAddress"`), 1)
	rawRoles := read("userstore/" + fixture + "-pair.json")
	var input struct {
		Cases []struct{ Name, Caller, Path, Body string }
	}
	if err := json.Unmarshal(read("file-user-order/cases.json"), &input); err != nil {
		t.Fatal(err)
	}
	var profiles []struct {
		Name      string
		Responses []struct {
			Name, ContentType string
			Status            int
			JSON              any
		}
	}
	if err := json.Unmarshal(read("userstore/"+fixture+"-http.json"), &profiles); err != nil || len(profiles) != 7 || len(input.Cases) != 20 {
		t.Fatalf("incomplete HTTP fixtures: %d/%d; %v", len(profiles), len(input.Cases), err)
	}
	for _, tc := range profiles {
		t.Run(tc.Name, func(t *testing.T) {
			dir := t.TempDir()
			policyFile, roleFile := filepath.Join(dir, "policy.json"), filepath.Join(dir, "roles.json")
			if err := os.WriteFile(policyFile, policy, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(roleFile, rawRoles, 0600); err != nil {
				t.Fatal(err)
			}
			var restarted atomic.Bool
			var firstReads, restartFromInitial atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.Contains(r.URL.Path, "/roles/download/"):
					version := r.URL.Query().Get("lastKnownRoleVersion")
					if !restarted.Load() && version == "-1" {
						firstReads.Add(1)
					} else if restarted.Load() && version == "-1" {
						restartFromInitial.Add(1)
					}
					if restarted.Load() && tc.Name == "admin-500" {
						w.WriteHeader(500)
						return
					}
					if restarted.Load() && tc.Name == "admin-304" || r.URL.Query().Get("lastKnownRoleVersion") == "4" {
						w.WriteHeader(304)
						return
					}
					w.Write(rawRoles)
				case strings.Contains(r.URL.Path, "/policies/download/"):
					w.Write(policy)
				default:
					w.WriteHeader(304)
				}
			}))
			defer server.Close()
			client, err := adminclient.New(adminclient.Config{BaseURL: server.URL, ServiceName: "gpdb_dev", LegacyEndpoints: true})
			if err != nil {
				t.Fatal(err)
			}
			opts := policystore.Options{ConvertEmailToUsername: true, CacheFile: filepath.Join(dir, "cache.json")}
			open := func() (*policystore.Store, *Refresher) {
				store, err := policystore.NewWithOptions("gpdb_dev", opts)
				if err != nil {
					t.Fatal(err)
				}
				if restarted.Load() {
					if err := store.RestoreCache(); err != nil {
						t.Fatal(err)
					}
				}
				if strings.HasPrefix(tc.Name, "admin") {
					ref := New(client, store)
					err := ref.Refresh(t.Context())
					if (err != nil) != (restarted.Load() && tc.Name == "admin-500") {
						t.Fatalf("refresh: %v", err)
					}
					return store, ref
				}
				rolePath := roleFile
				if restarted.Load() && tc.Name == "embedded-missing" {
					rolePath = ""
				}
				ref := NewLocal(store, dir)
				if diag, err := ref.LoadFiles(t.Context(), policyFile, rolePath, "", ""); diag != nil || err != nil {
					t.Fatalf("load: %v/%v", diag, err)
				}
				return store, ref
			}
			store, ref := open()
			if strings.Contains(tc.Name, "-") {
				restarted.Store(true)
				store, ref = open()
			}
			check := func() {
				t.Helper()
				h, err := pdprest.New(store, "gpdb_dev", func(*http.Request) string { return "delegate" }, map[string][]string{"gpdb_dev": {"delegate"}})
				if err != nil {
					t.Fatal(err)
				}
				if len(tc.Responses) != len(input.Cases) {
					t.Fatal("missing Java responses")
				}
				for i, row := range input.Cases {
					want := tc.Responses[i]
					if row.Name != want.Name {
						t.Fatal("request order changed")
					}
					req := httptest.NewRequest("POST", row.Path, strings.NewReader(row.Body))
					req.Header.Set("Content-Type", "application/json")
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
					var got any
					if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || want.Status != rec.Code || want.ContentType != rec.Header().Get("Content-Type") || !reflect.DeepEqual(got, want.JSON) {
						t.Errorf("%s got %d %s; Java %d %v", row.Name, rec.Code, rec.Body, want.Status, want.JSON)
					}
				}
			}
			check()
			if strings.HasPrefix(tc.Name, "admin") && (firstReads.Load() != 2 || restarted.Load() && restartFromInitial.Load() == 0) {
				t.Fatalf("expected independent role downloads: first=%d restart-from-initial=%d", firstReads.Load(), restartFromInitial.Load())
			}
			if tc.Name == "admin" {
				// The ordinary plugin now receives 304 and the hot retriever
				// must keep the exact role map built from the initial delivery.
				if err := ref.Refresh(t.Context()); err != nil {
					t.Fatal(err)
				}
				check()
			}
		})
	}
}
