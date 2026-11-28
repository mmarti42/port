package refresher

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/policystore"
)

// The original PolicyRefresher tries Admin on cold start before cache fallback.
// The native host explicitly restores its cache, then runs a conditional GET.
func TestStockRefreshVersions(t *testing.T) {
	var rows []struct {
		Restart                    bool
		Status                     int
		Version, JavaKnown, Active int64
	}
	raw, err := os.ReadFile("../../testdata/apache/stock-model/refresh.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 6 {
		t.Fatalf("want six refresh observations, got %d", len(rows))
	}
	dir := t.TempDir()
	var step int
	// Refresh returns only after all component requests have completed.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/policies/") {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		row := rows[step]
		want := row.JavaKnown
		if row.Restart {
			want = row.Active
		}
		if known := r.URL.Query().Get("lastKnownVersion"); known != fmt.Sprint(want) {
			t.Errorf("step %d known=%s; want %d", step, known, want)
		}
		if row.Status != http.StatusOK {
			w.WriteHeader(row.Status)
			return
		}
		fmt.Fprintf(w, `{"serviceName":"gpdb_dev","policyVersion":%d,"serviceDef":{"name":"greenplum","resources":[{"name":"database"}],"accessTypes":[{"name":"select"}]},"policies":[]}`, row.Version)
	}))
	defer server.Close()
	client, err := adminclient.New(adminclient.Config{BaseURL: server.URL, ServiceName: "gpdb_dev", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	var store *policystore.Store
	var r *Refresher
	for i, row := range rows {
		step = i
		if store == nil || row.Restart {
			store, err = policystore.NewWithOptions("gpdb_dev", policystore.Options{CacheFile: filepath.Join(dir, "cache.json")})
			if err != nil {
				t.Fatal(err)
			}
			if row.Restart {
				if err = store.RestoreCache(); err != nil {
					t.Fatal(err)
				}
			}
			r = New(client, store)
		}
		err = r.Refresh(t.Context())
		if (err != nil) != (row.Status == http.StatusServiceUnavailable) || store.Versions().Policies != row.Active {
			t.Fatalf("step %d: version %d, error %v", i, store.Versions().Policies, err)
		}
	}
}
