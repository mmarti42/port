package refresher

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

func TestPolicyDeltaRevocationRecovery(t *testing.T) {
	const definition = `"serviceName":"gp","serviceDef":{"name":"greenplum","resources":[{"name":"database"}],"accessTypes":[{"name":"select"}]}`
	const allow = `{"serviceType":"greenplum","policyType":0,"id":25,"resources":{"database":{"values":["prod"]}},"policyItems":[{"users":["alice"],"accesses":[{"type":"select"}]}]}`
	var phase, fullFetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "policies/download") {
			w.WriteHeader(304)
			return
		}
		q := r.URL.Query()
		if q.Get("supportsPolicyDeltas") == "false" {
			if q.Get("lastKnownVersion") != "-1" {
				t.Error("full download was conditional", q)
			}
			fullFetches.Add(1)
			fmt.Fprintf(w, `{%s,"policyVersion":%d,"policies":[%s]}`, definition, phase.Load()+1, allow)
			return
		}
		if phase.Load() == 1 {
			fmt.Fprint(w, `{`+definition+`,"policyVersion":2,"policyDeltas":[{"changeType":2,"policy":{"id":25,"serviceType":"greenplum","policyType":0}}]}`)
		} else {
			fmt.Fprint(w, `{`+definition+`,"policyVersion":3,"policyDeltas":[{"changeType":7}]}`)
		}
	}))
	defer srv.Close()
	admin, _ := adminclient.New(adminclient.Config{BaseURL: srv.URL, ServiceName: "gp"})
	opts := policystore.Options{CacheFile: filepath.Join(t.TempDir(), "pdp.json")}
	s, _ := policystore.NewWithOptions("gp", opts)
	r := NewWithDeltas(admin, s, DeltaOptions{Policies: true})
	req := model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "prod"}}}
	for i := range 3 {
		phase.Store(int32(i))
		if err := r.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		res, err := s.Evaluate(req)
		if err != nil || res.IsAllowed != (i != 1) || s.Versions().Policies != int64(i+1) {
			t.Fatal(i, res, err)
		}
		restarted, _ := policystore.NewWithOptions("gp", opts)
		if err := restarted.RestoreCache(); err != nil {
			t.Fatal(err)
		}
		cached, err := restarted.Evaluate(req)
		if err != nil || cached.IsAllowed != res.IsAllowed || restarted.Versions() != s.Versions() {
			t.Fatal("cache restore after policy update", i, cached, err)
		}
	}
	if fullFetches.Load() != 2 {
		t.Fatalf("full downloads %d, expected initial + recovery", fullFetches.Load())
	}
}

func TestTagDeltaRefreshAndCache(t *testing.T) {
	policies, err := os.ReadFile("../../testdata/greenplum/greenplum_tags.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct{ ServiceTags json.RawMessage }
	if err := json.Unmarshal(policies, &fixture); err != nil {
		t.Fatal(err)
	}
	var initial map[string]json.RawMessage
	if err := json.Unmarshal(fixture.ServiceTags, &initial); err != nil {
		t.Fatal(err)
	}
	initial["tagVersion"] = json.RawMessage("9")
	final, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	var phase, fullFetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := int(phase.Load())
		if !strings.Contains(r.URL.Path, "/tags/") {
			if p == 0 && strings.Contains(r.URL.Path, "policies/download") {
				w.Write(policies)
			} else {
				w.WriteHeader(http.StatusNotModified)
			}
			return
		}
		q := r.URL.Query()
		if q.Get("supportsTagDeltas") == "false" {
			fullFetches.Add(1)
			if q.Get("lastKnownVersion") != "-1" {
				t.Errorf("full tag request = %v", q)
			}
			if p == 0 {
				w.Write(fixture.ServiceTags)
			} else {
				w.Write(final)
			}
			return
		}
		if q.Get("lastKnownVersion") != strconv.Itoa(6+p) || q.Get("supportsTagDeltas") != "true" {
			t.Errorf("conditional tag request (phase %d) = %v", p, q)
		}
		fmt.Fprintf(w, `{"isDelta":true,"isTagsDeduped":%t,"serviceName":"gpdb_dev","tagVersion":%d,"resourceToTagIds":{"21":[]}}`, p == 2, 7+p)
	}))
	defer srv.Close()
	client, err := adminclient.New(adminclient.Config{BaseURL: srv.URL, ServiceName: "gpdb_dev"})
	if err != nil {
		t.Fatal(err)
	}
	opts := policystore.Options{CacheFile: filepath.Join(t.TempDir(), "policy-cache.json")}
	s, _ := policystore.NewWithOptions("gpdb_dev", opts)
	r := NewWithDeltas(client, s, DeltaOptions{Tags: true})
	var req model.AccessRequest
	if err := json.Unmarshal([]byte(`{"user":"fixture_reader","accessType":"select","accessTime":"2099-01-01T12:00:00Z","resource":{"elements":{"database":"lab","schema":"public","table":"scheduled"}}}`), &req); err != nil {
		t.Fatal(err)
	}
	check := func(v policystore.View, version int64, allowed bool) {
		t.Helper()
		result, err := v.Evaluate(req)
		if err != nil || v.Versions().Tags != version || result.IsAllowed != allowed {
			t.Fatalf("version %d, want allowed %t, got %+v, %v", v.Versions().Tags, allowed, result, err)
		}
	}
	var original policystore.View
	for i := range 3 {
		phase.Store(int32(i))
		if err := r.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			original = s.View()
		}
		check(original, 7, false)
		check(s.View(), int64(7+i), i == 1)
		restarted, _ := policystore.NewWithOptions("gpdb_dev", opts)
		if err := restarted.RestoreCache(); err != nil {
			t.Fatal(err)
		}
		check(restarted.View(), int64(7+i), i == 1)
	}
	if fullFetches.Load() != 2 {
		t.Fatalf("expected bootstrap and recovery, got %d full downloads", fullFetches.Load())
	}
}
