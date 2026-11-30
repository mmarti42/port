package refresher

import (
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

func TestFirstRoleReplyNotModified(t *testing.T) {
	policies, err := os.ReadFile("../../testdata/greenplum/acl/bootstrap-policies.json")
	if err != nil {
		t.Fatal(err)
	}
	var phase atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		version := r.URL.Query().Get("lastKnownVersion")
		switch {
		case strings.Contains(r.URL.Path, "/policies/download/") && version == "-1":
			w.Write(policies)
		case strings.Contains(r.URL.Path, "/roles/"):
			version = r.URL.Query().Get("lastKnownRoleVersion")
			expected := "-1"
			if phase.Load() >= 2 {
				expected = "4"
			}
			if version != expected {
				t.Errorf("polled roles at version %q, expected %q", version, expected)
			}
			switch phase.Load() {
			case 1:
				w.Write([]byte(`{"serviceName":"gpdb_dev","roleVersion":4,"rangerRoles":[{"name":"employee","users":[{"name":"alice"}]}]}`))
			case 3:
				w.WriteHeader(http.StatusForbidden)
			default:
				w.WriteHeader(http.StatusNotModified)
			}
		default:
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer srv.Close()
	options := policystore.Options{CacheFile: filepath.Join(t.TempDir(), "cache.json")}
	store, err := policystore.NewWithOptions("gpdb_dev", options)
	if err != nil {
		t.Fatal(err)
	}
	client, err := adminclient.New(adminclient.Config{ServiceName: "gpdb_dev", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	r := New(client, store)
	check := func(v policystore.View, version int64) {
		t.Helper()
		if v.Versions().Roles != version {
			t.Fatalf("wanted role version %d, got %+v", version, v.Versions())
		}
		for _, q := range []struct {
			db    string
			allow bool
		}{{"direct", true}, {"member", version == 4}, {"outside", false}} {
			result, err := v.Evaluate(model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": q.db}}})
			if err != nil || result.IsAllowed != q.allow || q.db == "outside" && (result.PolicyID != 7604 || result.Reason != "JavaScript execution is disabled") {
				t.Fatalf("%s: result %+v, err %v", q.db, result, err)
			}
		}
	}
	if err := r.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := store.View()
	check(before, -1)
	for _, p := range []int32{1, 2, 3} {
		phase.Store(p)
		err := r.Refresh(t.Context())
		if (err != nil) != (p == 3) {
			t.Fatalf("phase %d error %v", p, err)
		}
		check(store.View(), 4)
		check(before, -1)
	}
	cold, err := policystore.NewWithOptions("gpdb_dev", options)
	if err != nil {
		t.Fatal(err)
	}
	if err = cold.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	check(cold.View(), 4)
}
