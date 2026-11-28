package refresher

import (
	"encoding/json"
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

func TestDisabledRetrieversSkipAdminDownloads(t *testing.T) {
	policies, err := os.ReadFile("../../testdata/greenplum/evaluator-state/full.json")
	if err != nil {
		t.Fatal(err)
	}
	var downloads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/tags/"), strings.Contains(r.URL.Path, "/xusers/"):
			downloads.Add(1)
			http.Error(w, "disabled retriever endpoint", http.StatusForbidden)
		case strings.Contains(r.URL.Path, "/policies/download/") && r.URL.Query().Get("lastKnownVersion") == "-1":
			w.Write(policies)
		default:
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer server.Close()
	client, err := adminclient.New(adminclient.Config{BaseURL: server.URL, ServiceName: "gpdb_dev"})
	if err != nil {
		t.Fatal(err)
	}
	store, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{DisableTagRetriever: true, DisableUserStoreRetriever: true})
	if err != nil {
		t.Fatal(err)
	}
	refresher := New(client, store)
	for i := 0; i < 2; i++ {
		if err := refresher.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if downloads.Load() != 0 || store.Versions().Tags != -1 {
		t.Fatal(downloads.Load(), store.Versions())
	}
	for _, q := range []struct {
		db, user string
		id       int64
	}{{"plain", "reader", 1900}, {"classified", "tag_reader", -1}} {
		result, err := store.Evaluate(model.AccessRequest{User: q.user, AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": q.db}}})
		if err != nil || result.PolicyID != q.id {
			t.Fatal(q, result, err)
		}
	}
}

// The public Ranger file retriever returns its document once per instance,
// even when tagFileCount is nonzero. A newly initialized repository sees the
// current file. Use real tag and resource policies to observe both decisions.
func TestFileTagRetrieverLifecycle(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/greenplum_tags.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	var def map[string]json.RawMessage
	if err := json.Unmarshal(fixture["serviceDef"], &def); err != nil {
		t.Fatal(err)
	}
	def["contextEnrichers"] = json.RawMessage(`[{"enricher":"org.apache.ranger.plugin.contextenricher.RangerTagEnricher","enricherOptions":{"tagRetrieverClassName":"org.apache.ranger.plugin.contextenricher.RangerFileBasedTagRetriever","serviceTagsFileName":"/deployment/gp-tags.json","tagFileCount":"2"}}]`)
	fixture["serviceDef"], err = json.Marshal(def)
	if err != nil {
		t.Fatal(err)
	}
	tags := fixture["serviceTags"]
	delete(fixture, "serviceTags")
	policies, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "deployment"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "deployment", "gp-tags.json")
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(tags)
	var phase, requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/tags/"):
			requests.Add(1)
			http.Error(w, "file-tag service has no tag endpoint", http.StatusForbidden)
		case strings.Contains(r.URL.Path, "/policies/download/") && phase.Load() != 1:
			w.Write(policies)
		case strings.Contains(r.URL.Path, "/xusers/") && phase.Load() == 1:
			w.Write([]byte(`{"userStoreVersion":2}`))
		default:
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer srv.Close()
	c, err := adminclient.New(adminclient.Config{BaseURL: srv.URL, ServiceName: "gpdb_dev"})
	if err != nil {
		t.Fatal(err)
	}
	opts := policystore.Options{TagResourceDir: root, CacheFile: filepath.Join(root, "cache.json")}
	s, _ := policystore.NewWithOptions("gpdb_dev", opts)
	ref := New(c, s)
	var req model.AccessRequest
	if err := json.Unmarshal([]byte(`{"user":"fixture_reader","accessType":"select","accessTime":"2025-02-01T00:00:00Z","resource":{"elements":{"database":"lab","schema":"public","table":"scheduled"}}}`), &req); err != nil {
		t.Fatal(err)
	}
	check := func(v policystore.View, version, id int64, allowed bool) {
		t.Helper()
		got, err := v.Evaluate(req)
		if err != nil || got.PolicyID != id || got.IsAllowed != allowed || v.Versions().Tags != version {
			t.Fatalf("versions %+v, got %+v, %v; want tag version %d policy %d allowed %v", v.Versions(), got, err, version, id, allowed)
		}
	}
	refresh := func(n int32) {
		t.Helper()
		phase.Store(n)
		if err := ref.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	refresh(0)
	first := s.View()
	check(first, 7, 201, false)
	// File retriever accepts the document's informational serviceName. The
	// same JSON supplied by the Admin endpoint would fail identity validation.
	write([]byte(`{"serviceName":"export-name","tagVersion":8}`))
	refresh(1)
	check(s.View(), 7, 201, false)
	refresh(2)
	check(s.View(), 8, 101, true)
	check(first, 7, 201, false)
	restored := func() policystore.View {
		t.Helper()
		store, _ := policystore.NewWithOptions("gpdb_dev", opts)
		if err := store.RestoreCache(); err != nil {
			t.Fatal(err)
		}
		return store.View()
	}
	write([]byte("{"))
	if err := ref.Refresh(t.Context()); err == nil {
		t.Fatal("accepted invalid tag content")
	}
	check(s.View(), 8, 101, true)
	check(restored(), 8, 101, true)
	write(tags)
	check(restored(), 7, 201, false)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	check(restored(), 7, 201, false)
	if requests.Load() != 0 {
		t.Fatalf("called the Admin tags endpoint %d times", requests.Load())
	}
}
