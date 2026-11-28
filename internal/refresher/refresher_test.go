package refresher

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

func TestRefreshPublishRetryAndDeletion(t *testing.T) {
	var mu sync.Mutex
	phase := 0
	setPhase := func(p int) { mu.Lock(); defer mu.Unlock(); phase = p }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		p := phase
		mu.Unlock()
		q := r.URL.Query()
		switch {
		case strings.Contains(r.URL.Path, "policies/download"):
			want := []string{"-1", "1", "1", "2", "2", "-1"}[p]
			if q.Get("lastKnownVersion") != want {
				t.Errorf("phase %d policy version = %s, want %s", p, q.Get("lastKnownVersion"), want)
			}
			if p == 3 {
				http.NotFound(w, r)
				return
			}
			if p == 4 {
				w.WriteHeader(404)
				fmt.Fprint(w, `"RANGER_ERROR_SERVICE_NOT_FOUND: ServiceName=gpdb_dev"`)
				return
			}
			if p == 5 {
				w.WriteHeader(304)
				return
			}
			version := 1
			if p > 0 {
				version = 2
			}
			fmt.Fprintf(w, `{"serviceName":"gpdb_dev","policyVersion":%d,"serviceDef":{"name":"greenplum","resources":[{"name":"database"}],"accessTypes":[{"name":"select"}]},"policies":[{"id":%d,"resources":{"database":{"values":["db"]}},"policyItems":[{"groups":["analysts"],"accesses":[{"type":"select"}]}]}]}`, version, version)
		case strings.Contains(r.URL.Path, "/roles/"):
			if p == 0 {
				fmt.Fprint(w, `{"serviceName":"gpdb_dev","roleVersion":3}`)
			} else {
				w.WriteHeader(304)
			}
		case strings.Contains(r.URL.Path, "/tags/"):
			if p == 1 {
				http.Error(w, "offline", 503)
				return
			}
			if p == 0 {
				fmt.Fprint(w, `{"serviceName":"gpdb_dev","tagVersion":5}`)
			} else {
				w.WriteHeader(304)
			}
		case strings.Contains(r.URL.Path, "/xusers/"):
			if p == 0 {
				fmt.Fprint(w, `{"userStoreVersion":4,"userGroupMapping":{"alice":["analysts"]}}`)
			} else {
				w.WriteHeader(304)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := adminclient.New(adminclient.Config{BaseURL: server.URL, ServiceName: "gpdb_dev", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	store, _ := policystore.NewWithOptions("gpdb_dev", policystore.Options{UseRangerGroups: true})
	refresh := New(client, store)
	if err := refresh.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	req := model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "db"}}}
	check := func(v policystore.View, id int64) {
		t.Helper()
		got, err := v.Evaluate(req)
		if err != nil || !got.IsAllowed || got.PolicyID != id {
			t.Fatalf("want grant %d, got %+v, %v", id, got, err)
		}
	}
	pinned := store.View()
	check(pinned, 1)
	setPhase(1)
	if err := refresh.Refresh(t.Context()); err == nil {
		t.Fatal("published after tag failure")
	}
	check(store.View(), 1)
	setPhase(2)
	if err := refresh.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(store.View(), 2)
	check(pinned, 1)
	setPhase(3)
	if err := refresh.Refresh(t.Context()); err == nil || !store.Ready() {
		t.Fatalf("plain 404 invalidated store: %v", err)
	}
	setPhase(4)
	if err := refresh.Refresh(t.Context()); !errors.Is(err, adminclient.ErrServiceNotFound) || store.Ready() {
		t.Fatalf("deleted service: err=%v ready=%v", err, store.Ready())
	}
	setPhase(5)
	if err := refresh.Refresh(t.Context()); !errors.Is(err, policystore.ErrNotReady) {
		t.Fatalf("304 without state: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := refresh.Run(ctx, 1, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
