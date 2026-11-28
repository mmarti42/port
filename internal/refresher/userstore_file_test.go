package refresher

import (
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

func TestRefreshWithMergedUserStore(t *testing.T) {
	var remoteUsers atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/xusers/"):
			remoteUsers.Add(1)
			http.Error(w, "unexpected user store source", 500)
		case strings.Contains(r.URL.Path, "/policies/download/") && r.URL.Query().Get("lastKnownVersion") == "-1":
			fmt.Fprint(w, `{"serviceName":"gp","policyVersion":4,"serviceDef":{"name":"greenplum","resources":[{"name":"db"}],"accessTypes":[{"name":"read"}]},"policies":[{"id":42,"resources":{"db":{"values":["books"]}},"policyItems":[{"groups":["readers"],"accesses":[{"type":"read"}]}]}]}`)
		default:
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	options := policystore.Options{UseRangerGroups: true, CacheFile: filepath.Join(dir, "cache.json")}
	s, _ := policystore.NewWithOptions("gp", options)
	client, err := adminclient.New(adminclient.Config{BaseURL: srv.URL, ServiceName: "gp"})
	if err != nil {
		t.Fatal(err)
	}
	r := NewWithConfig(client, s, Config{UserStoreFile: path})
	writeUsers := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	req := model.AccessRequest{User: "alice", AccessType: "read", Resource: model.AccessResource{Elements: map[string]string{"db": "books"}}}
	check := func(v policystore.View, version int64, allow bool) {
		t.Helper()
		res, err := v.Evaluate(req)
		if err != nil || res.IsAllowed != allow || v.Versions().UserStore != version {
			t.Fatal(v.Versions(), res, err)
		}
	}
	writeUsers(`{"userStoreVersion":6,"userGroupMapping":{"alice":["readers"]}}`)
	if err := r.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	first := s.View()
	check(first, 6, true)
	writeUsers(`{"userStoreVersion":7,`)
	if err := r.Refresh(t.Context()); err == nil {
		t.Fatal("accepted incomplete merged user store")
	}
	check(s.View(), 6, true)
	writeUsers(`{"userStoreVersion":7,"userGroupMapping":{}}`)
	if err := r.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(first, 6, true)
	check(s.View(), 7, false)
	restored, _ := policystore.NewWithOptions("gp", options)
	if err := restored.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	check(restored.View(), 7, false)
	if remoteUsers.Load() != 0 {
		t.Fatal("local membership was replaced from the Admin endpoint")
	}
}
