package refresher

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

func TestExplicitTagAdminPolls(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/greenplum_tags.json")
	if err != nil {
		t.Fatal(err)
	}
	var full map[string]any
	if err := json.Unmarshal(raw, &full); err != nil {
		t.Fatal(err)
	}
	tags, err := json.Marshal(full["serviceTags"])
	if err != nil {
		t.Fatal(err)
	}
	delete(full, "serviceTags")
	delete(full, "tests")
	for _, repository := range []map[string]any{full, full["tagPolicies"].(map[string]any)} {
		repository["serviceDef"].(map[string]any)["updateTime"] = "2025-07-19T00:00:00Z"
	}
	full["serviceDef"].(map[string]any)["contextEnrichers"] = []any{map[string]any{
		"name": "TagEnricher", "enricher": "org.apache.ranger.plugin.contextenricher.RangerTagEnricher",
		"enricherOptions": map[string]string{"tagRetrieverClassName": "org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever"},
	}}
	packet := func(version int) []byte {
		full["policyVersion"] = version
		p, err := json.Marshal(full)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	type poll struct {
		policy      []byte
		tagStatus   int
		wantVersion string
		removed     bool
		empty       bool
		unreadable  bool
		truncated   bool
	}
	var active atomic.Pointer[poll]
	var tagPolls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := active.Load()
		switch {
		case strings.Contains(r.URL.Path, "/policies/download/"):
			if state.removed {
				w.WriteHeader(404)
				w.Write([]byte(`"RANGER_ERROR_SERVICE_NOT_FOUND: ServiceName=gpdb_dev"`))
				return
			}
			if state.policy != nil {
				w.Write(state.policy)
				return
			}
		case strings.Contains(r.URL.Path, "/tags/"):
			tagPolls.Add(1)
			if got := r.URL.Query().Get("lastKnownVersion"); got != state.wantVersion {
				t.Errorf("tag poll sent version %q; want %q", got, state.wantVersion)
			}
			if state.unreadable {
				if state.truncated {
					w.Header().Set("Content-Length", "40")
				}
				io.WriteString(w, `{"tagVersion":`)
				return
			}
			w.WriteHeader(state.tagStatus)
			if state.tagStatus == 200 {
				if state.empty {
					w.Write([]byte(`{"serviceName":"gpdb_dev","tagVersion":8}`))
				} else {
					w.Write(tags)
				}
			}
			if state.tagStatus == 404 {
				w.Write([]byte(`"RANGER_ERROR_SERVICE_NOT_FOUND: ServiceName=gpdb_dev"`))
			}
			return
		}
		w.WriteHeader(304)
	}))
	defer server.Close()
	client, err := adminclient.New(adminclient.Config{BaseURL: server.URL, ServiceName: "gpdb_dev", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	cache := policystore.Options{CacheFile: filepath.Join(t.TempDir(), "gp.json")}
	store, err := policystore.NewWithOptions("gpdb_dev", cache)
	if err != nil {
		t.Fatal(err)
	}
	refresh := New(client, store)
	pollAdmin := func(p poll) error { active.Store(&p); return refresh.Refresh(t.Context()) }
	expectHTTP := func(err error, status int) {
		t.Helper()
		var reply *adminclient.HTTPError
		if !errors.As(err, &reply) || reply.StatusCode != status {
			t.Fatalf("expected HTTP %d diagnostic, got %v", status, err)
		}
	}
	decision := func(v policystore.View, table string, id int64, allow bool) {
		t.Helper()
		req := model.AccessRequest{User: "fixture_reader", AccessType: "select", AccessTime: &model.AccessTime{Time: time.UnixMilli(1738368000000)}, Resource: model.AccessResource{Elements: map[string]string{"database": "lab", "schema": "public", "table": table}}}
		got, err := v.Evaluate(req)
		if err != nil || got.PolicyID != id || got.IsAllowed != allow {
			t.Fatalf("%s: want %d/%v, got %+v, %v", table, id, allow, got, err)
		}
	}
	if err := pollAdmin(poll{tagStatus: 304, wantVersion: "-1"}); !errors.Is(err, policystore.ErrNotReady) {
		t.Fatalf("no cached or fresh policy: %v", err)
	}
	for _, status := range []int{403, 500} {
		// TagAdminRefreshOracle.conditionalTagDownloads starts each status
		// with its own plugin and empty cache.
		options := policystore.Options{CacheFile: filepath.Join(t.TempDir(), "gp.json")}
		cold, err := policystore.NewWithOptions("gpdb_dev", options)
		if err != nil {
			t.Fatal(err)
		}
		coldRefresh := New(client, cold)
		active.Store(&poll{tagStatus: status, wantVersion: "-1"})
		expectHTTP(coldRefresh.Refresh(t.Context()), status)
		if _, err := cold.View().Evaluate(model.AccessRequest{}); !errors.Is(err, policystore.ErrNotReady) || cold.Ready() {
			t.Fatalf("cold HTTP %d without a policy: ready=%v, err=%v", status, cold.Ready(), err)
		}
		before := tagPolls.Load()
		active.Store(&poll{policy: packet(11), tagStatus: status, wantVersion: "-1"})
		expectHTTP(coldRefresh.Refresh(t.Context()), status)
		if tagPolls.Load() == before {
			t.Fatalf("cold profile %d did not request tags", status)
		}
		if v := cold.Versions(); v.Policies != 11 || v.Tags != -1 {
			t.Fatalf("cold HTTP %d published versions %+v", status, v)
		}
		compareColdTagAdmin(t, cold.View(), status)
		restored, err := policystore.NewWithOptions("gpdb_dev", options)
		if err != nil {
			t.Fatal(err)
		}
		if err := restored.RestoreCache(); err != nil || restored.Versions() != cold.Versions() {
			t.Fatalf("restore after HTTP %d: versions %+v, err=%v", status, restored.Versions(), err)
		}
		compareColdTagAdmin(t, restored.View(), status)
		active.Store(&poll{tagStatus: 200, wantVersion: "-1"})
		if err := coldRefresh.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		if v := cold.Versions(); v.Policies != 11 || v.Tags != 7 {
			t.Fatalf("recovered versions %+v", v)
		}
		decision(cold.View(), "held", 203, false)
		decision(cold.View(), "published", 202, true)
	}
	for _, truncated := range []bool{false, true} {
		err := pollAdmin(poll{policy: packet(11), tagStatus: 200, wantVersion: "-1", unreadable: true, truncated: truncated})
		if err == nil || store.Ready() {
			t.Fatalf("cold unreadable tag document: ready=%v, err=%v", store.Ready(), err)
		}
	}
	if err := pollAdmin(poll{policy: packet(11), tagStatus: 304, wantVersion: "-1"}); err != nil {
		t.Fatal(err)
	}
	if store.Versions().Tags != -1 {
		t.Fatal(store.Versions())
	}
	decision(store.View(), "plain", 101, true)
	decision(store.View(), "unconfigured", -1, false)
	decision(store.View(), "held", 101, true)
	decision(store.View(), "published", -1, false)
	if err := pollAdmin(poll{tagStatus: 200, wantVersion: "-1"}); err != nil {
		t.Fatal(err)
	}
	held := store.View()
	decision(held, "held", 203, false)
	for _, status := range []int{304, 403, 404, 500, 204} {
		err := pollAdmin(poll{tagStatus: status, wantVersion: "7"})
		if status == 304 {
			if err != nil {
				t.Fatal(err)
			}
		} else {
			expectHTTP(err, status)
		}
		decision(store.View(), "held", 203, false)
		decision(store.View(), "unconfigured", -1, false)
		if store.Versions().Tags != 7 || store.Versions().Policies != 11 {
			t.Fatal(store.Versions())
		}
	}
	expectHTTP(pollAdmin(poll{policy: packet(12), tagStatus: 500, wantVersion: "-1"}), 500)
	if store.Versions().Policies != 12 || store.Versions().Tags != 7 || held.Versions().Policies != 11 {
		t.Fatal(store.Versions(), held.Versions())
	}
	decision(store.View(), "held", 203, false)
	// The next policy drops the resource grant for plain. Keep enforcing the
	// known tag assignments while the endpoint produces unreadable data.
	table := full["policies"].([]any)[0].(map[string]any)["resources"].(map[string]any)["table"].(map[string]any)
	values := table["values"].([]any)
	if values[0] != "plain" {
		t.Fatalf("expected resource grant for plain, got %v", values)
	}
	table["values"] = values[1:]
	for i, truncated := range []bool{false, true} {
		version := 13 + i
		err := pollAdmin(poll{policy: packet(version), tagStatus: 200, wantVersion: "-1", unreadable: true, truncated: truncated})
		var syntax *json.SyntaxError
		if truncated && !errors.Is(err, io.ErrUnexpectedEOF) || !truncated && !errors.As(err, &syntax) {
			t.Fatalf("truncated=%t: expected tag download diagnostic, got %v", truncated, err)
		}
		if v := store.Versions(); v.Policies != int64(version) || v.Tags != 7 {
			t.Fatalf("truncated=%t: versions %+v", truncated, v)
		}
		decision(store.View(), "plain", -1, false)
		decision(store.View(), "held", 203, false)
		decision(store.View(), "published", 202, true)
		decision(held, "plain", 101, true)
	}
	for _, status := range []int{304, 403, 500} {
		store, err = policystore.NewWithOptions("gpdb_dev", cache)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.RestoreCache(); err != nil {
			t.Fatal(err)
		}
		refresh = New(client, store)
		err := pollAdmin(poll{tagStatus: status, wantVersion: "-1"})
		if status == 304 {
			if err != nil {
				t.Fatal(err)
			}
		} else {
			expectHTTP(err, status)
		}
		decision(store.View(), "held", 203, false)
		decision(store.View(), "unconfigured", -1, false)
		decision(store.View(), "plain", -1, false)
		decision(store.View(), "published", 202, true)
		if err := pollAdmin(poll{tagStatus: 304, wantVersion: "7"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := pollAdmin(poll{tagStatus: 200, wantVersion: "7", empty: true}); err != nil {
		t.Fatal(err)
	}
	if store.Versions().Tags != 8 {
		t.Fatal(store.Versions())
	}
	decision(store.View(), "held", 101, true)
	decision(store.View(), "unconfigured", -1, false)
	decision(held, "held", 203, false)
	err = pollAdmin(poll{removed: true})
	if !errors.Is(err, adminclient.ErrServiceNotFound) || store.Ready() {
		t.Fatalf("policy endpoint reported removal: ready=%t err=%v", store.Ready(), err)
	}
}

// Compare the embedded decision and select policy ID asserted by the Java
// oracle. The status is the Admin download response, not a PDP HTTP response.
func compareColdTagAdmin(t *testing.T, view policystore.View, status int) {
	t.Helper()
	expected := []struct {
		table, decision string
		id              int64
	}{
		{"plain", "ALLOW", 101}, {"unconfigured", "DENY", -1},
		{"held", "ALLOW", 101}, {"published", "DENY", -1},
	}
	mismatches := 0
	for _, tc := range expected {
		req := authz.Request{
			User:    &authz.User{Name: "fixture_reader"},
			Access:  &authz.Access{Resource: &authz.Resource{Name: "table:lab/public/" + tc.table}, Permissions: []string{"select"}},
			Context: &authz.Context{ServiceName: "gpdb_dev", AccessTime: 1738368000000, AdditionalInfo: map[string]any{}},
		}
		got, err := authz.Authorize(view, "gpdb_dev", req)
		permission, present := got.Permissions["select"]
		if err != nil {
			t.Errorf("cold Admin %d/%s: Java %s/%d, Go returned %v", status, tc.table, tc.decision, tc.id, err)
		} else if !present || got.Decision != tc.decision || permission.Access.Policy.ID != tc.id {
			t.Errorf("cold Admin %d/%s: Java %s/%d, Go %s/%d (select present=%t)", status, tc.table, tc.decision, tc.id, got.Decision, permission.Access.Policy.ID, present)
		} else {
			continue
		}
		mismatches++
	}
	t.Logf("cold Admin %d: %d requests, %d matched, %d discrepancies", status, len(expected), len(expected)-mismatches, mismatches)
}
