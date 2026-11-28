package refresher

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestPublicUserStoreDedup(t *testing.T) {
	dir := "../../testdata/greenplum/userstore"
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var suite struct {
		Store json.RawMessage
		Cases []struct {
			Source                           string
			Dedup                            bool
			Allow, RestoreTrue, RestoreFalse []string
		}
	}
	if err := json.Unmarshal(read("dedup.json"), &suite); err != nil {
		t.Fatal(err)
	}
	policies := read("dedup-policies.json")
	const service = "gpdb_dev"
	check := func(t *testing.T, store *policystore.Store, allow []string) {
		t.Helper()
		for i, resource := range []string{"names", "membership", "attribute"} {
			body := fmt.Sprintf(`{"user":{"name":"z"},"access":{"resource":{"name":"database:%s"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}`, resource)
			var request authz.Request
			if err := json.Unmarshal([]byte(body), &request); err != nil {
				t.Fatal(err)
			}
			result, err := authz.Authorize(store.View(), service, request)
			if err != nil {
				t.Fatal(err)
			}
			expected, id := "DENY", int64(-1)
			if slices.Contains(allow, resource) {
				expected, id = "ALLOW", int64(851+i)
			}
			access := result.Permissions["select"].Access
			if result.Decision != expected || access.Decision != expected || access.Policy.ID != id ||
				id == -1 && access.Policy.Version != nil || id != -1 && (access.Policy.Version == nil || *access.Policy.Version != 2) {
				t.Errorf("%s: expected %s policy %d, got %+v", resource, expected, id, access)
			}
		}
	}
	for _, row := range suite.Cases {
		t.Run(fmt.Sprintf("%s-dedup-%t", row.Source, row.Dedup), func(t *testing.T) {
			cache := filepath.Join(t.TempDir(), "cache.json")
			open := func(dedup bool) *policystore.Store {
				store, err := policystore.NewWithOptions(service, policystore.Options{DisableUserStoreStringDedup: !dedup, CacheFile: cache})
				if err != nil {
					t.Fatal(err)
				}
				return store
			}
			store := open(row.Dedup)
			switch row.Source {
			case "embedded":
				users := filepath.Join(t.TempDir(), "users.json")
				if err := os.WriteFile(users, suite.Store, 0600); err != nil {
					t.Fatal(err)
				}
				if warning, err := NewLocal(store, "").LoadFiles(t.Context(), filepath.Join(dir, "dedup-policies.json"), "", "", users); warning != nil || err != nil {
					t.Fatalf("load local: %v %v", warning, err)
				}
			case "admin":
				var fetched atomic.Bool
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case strings.Contains(r.URL.Path, "/policies/download/"):
						_, _ = w.Write(policies)
					case strings.Contains(r.URL.Path, "/xusers/"):
						fetched.Store(true)
						_, _ = w.Write(suite.Store)
					default:
						w.WriteHeader(http.StatusNotModified)
					}
				}))
				defer server.Close()
				client, err := adminclient.New(adminclient.Config{BaseURL: server.URL, ServiceName: service})
				if err != nil {
					t.Fatal(err)
				}
				if err = New(client, store).Refresh(t.Context()); err != nil || !fetched.Load() {
					t.Fatalf("Admin source: %v (user store fetched=%t)", err, fetched.Load())
				}
			default:
				t.Fatal("unrecognized source", row.Source)
			}
			check(t, store, row.Allow)
			original, err := os.ReadFile(cache)
			if err != nil {
				t.Fatal(err)
			}
			for _, mode := range []bool{true, false} {
				if err = os.WriteFile(cache, original, 0600); err != nil {
					t.Fatal(err)
				}
				restored := open(mode)
				if err = restored.RestoreCache(); err != nil {
					t.Fatal(err)
				}
				expected := row.RestoreFalse
				if mode {
					expected = row.RestoreTrue
				}
				check(t, restored, expected)
				if mode {
					again := open(false)
					if err = again.RestoreCache(); err != nil {
						t.Fatal(err)
					}
					check(t, again, row.RestoreTrue)
				}
			}
		})
	}

	t.Run("cache written before the dedup setting was supported", func(t *testing.T) {
		cache := filepath.Join(t.TempDir(), "cache.json")
		// The previous native format retained the original input, even though
		// the installed Java-compatible view always had dedup.strings=true.
		old, err := json.Marshal(map[string]any{
			"format": 1, "service": service,
			"documents": map[string]any{
				"policies": json.RawMessage(policies), "userStore": suite.Store, "userStoreOrigin": "materialized",
				"normalizationUserStore": suite.Store, "normalizationSource": "materialized",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(cache, old, 0600); err != nil {
			t.Fatal(err)
		}
		store, err := policystore.NewWithOptions(service, policystore.Options{DisableUserStoreStringDedup: true, CacheFile: cache})
		if err != nil {
			t.Fatal(err)
		}
		if err = store.RestoreCache(); err != nil {
			t.Fatal(err)
		}
		check(t, store, []string{"attribute"})
		if !store.View().HasUserStoreDocument(suite.Store) {
			t.Fatal("restoring the old cache lost the fingerprint of the source document")
		}
	})
}
