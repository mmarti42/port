package refresher

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

// The stock RangerRolesProvider follows these five transitions against the
// production Admin REST reader in RoleOptionNumberLimits.java.
func TestRoleOptionNumberAdminLifecycle(t *testing.T) {
	const service = "gpdb_dev"
	policy, err := os.ReadFile("../../testdata/greenplum/requestscripts/closed-function-values/policies.json")
	if err != nil {
		t.Fatal(err)
	}
	var source atomic.Value
	packet := func(v int, num string) string {
		return fmt.Sprintf(`{"roleVersion":%d,"serviceName":"gpdb_dev","rangerRoles":[{"name":"staff","options":{"n":[%s]}}]}`, v, num)
	}
	bad := packet(8, strings.Repeat("9", 1001))
	source.Store(bad)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/roles/"):
			fmt.Fprint(w, source.Load().(string))
		case strings.Contains(r.URL.Path, "/policies/"):
			if r.URL.Query().Get("lastKnownVersion") != "-1" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Write(policy)
		default:
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer server.Close()
	client, err := adminclient.New(adminclient.Config{BaseURL: server.URL, ServiceName: service, LegacyEndpoints: true})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := client.Roles(t.Context(), -1, 0); !errors.Is(err, model.ErrRoleOptionNumber) || r.Document != nil || len(r.RawJSON) != 0 {
		t.Fatalf("Admin published invalid DTO: %+v %v", r, err)
	}
	opts := policystore.Options{CacheFile: filepath.Join(t.TempDir(), "cache.json")}
	open := func() (*policystore.Store, *Refresher) {
		s, e := policystore.NewWithOptions(service, opts)
		if e != nil {
			t.Fatal(e)
		}
		if e = s.RestoreCache(); e != nil {
			t.Fatal(e)
		}
		return s, New(client, s)
	}
	s, r := open()
	check := func(want int64, failed bool) error {
		t.Helper()
		err := r.Refresh(t.Context())
		if errors.Is(err, model.ErrRoleOptionNumber) != failed || err != nil && !failed || !s.Ready() || s.View().Versions().Roles != want {
			t.Fatalf("want roles %d (invalid=%v), got %+v, err=%v", want, failed, s.View().Versions(), err)
		}
		return err
	}
	check(-1, true)
	source.Store(packet(7, "999"))
	check(7, false)
	source.Store(bad)
	check(7, true)
	if err := s.InstallUpdate(s.View(), policystore.Documents{Roles: []byte(bad)}); !errors.Is(err, model.ErrRoleOptionNumber) || s.View().Versions().Roles != 7 {
		t.Fatal("unvalidated raw Admin delivery", err)
	}
	s, r = open()
	check(7, true)
	// A streaming boundary diagnostic retains the last good roles both in
	// memory and on disk, independently of Java's thread-local buffer history.
	body := packet(8, "1."+strings.Repeat("2", 1000))
	source.Store(strings.Replace(body, `"name":"staff"`, `"name":"staff","description":"`+strings.Repeat("описание🙂 ", 5000)+`"`, 1))
	if err := check(7, true); !strings.Contains(err.Error(), "streaming parser boundary") {
		t.Fatal(err)
	}
	s, r = open()
	check(7, true)
	source.Store(packet(9, "8"))
	check(9, false)
}
