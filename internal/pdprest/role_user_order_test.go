package pdprest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/refresher"
)

func TestRoleEmailOrderThroughEmbeddedHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/"
	read := func(path string, dest any) {
		t.Helper()
		raw, err := os.ReadFile(root + path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, dest); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
	}
	var cases struct{ Cases []emailOrderRequest }
	var suite struct {
		EnricherOptions map[string]string
		Profiles        []struct {
			Name  string
			Roles json.RawMessage
		}
	}
	var java []emailOrderPhase
	var policies map[string]any
	read("file-user-order/cases.json", &cases)
	read("file-user-order/policies.json", &policies)
	read("role-user-order/profiles.json", &suite)
	read("role-user-order/java-http.json", &java)
	if len(suite.Profiles) != 6 || len(cases.Cases) != 20 || len(java) != 2*len(suite.Profiles) {
		t.Fatalf("incomplete corpus: %d profiles, %d requests, %d Java phases", len(suite.Profiles), len(cases.Cases), len(java))
	}
	enrichers := policies["serviceDef"].(map[string]any)["contextEnrichers"].([]any)
	enrichers[0].(map[string]any)["enricherOptions"] = suite.EnricherOptions
	policyBytes, err := json.Marshal(policies)
	if err != nil {
		t.Fatal(err)
	}

	for i, profile := range suite.Profiles {
		t.Run(profile.Name, func(t *testing.T) {
			var policyDownloads, roleDownloads atomic.Int32
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/service/plugins/policies/download/gpdb_dev":
					policyDownloads.Add(1)
					w.Write(policyBytes)
				case "/service/roles/download/gpdb_dev":
					roleDownloads.Add(1)
					w.Write(profile.Roles)
				default:
					w.WriteHeader(http.StatusNotModified)
				}
			}))
			defer api.Close()
			client, err := adminclient.New(adminclient.Config{BaseURL: api.URL, ServiceName: "gpdb_dev", LegacyEndpoints: true})
			if err != nil {
				t.Fatal(err)
			}
			opts := policystore.Options{ConvertEmailToUsername: true, CacheFile: filepath.Join(t.TempDir(), "cache.json")}
			for phase, restore := range []bool{false, true} {
				store, err := policystore.NewWithOptions("gpdb_dev", opts)
				if err != nil {
					t.Fatal(err)
				}
				if restore {
					if err := store.RestoreCache(); err != nil {
						t.Fatal(err)
					}
				}
				beforePolicies, beforeRoles := policyDownloads.Load(), roleDownloads.Load()
				if err := refresher.New(client, store).Refresh(t.Context()); err != nil {
					t.Fatal(err)
				}
				if policyDownloads.Load() <= beforePolicies || roleDownloads.Load() <= beforeRoles {
					t.Fatal("expected fresh policy and role downloads")
				}
				matches := java[2*i+phase].compareHTTP(t, store, profile.Name, restore, cases.Cases)
				t.Logf("restore=%t full HTTP responses %d/%d", restore, matches, len(cases.Cases))
			}
		})
	}
}
