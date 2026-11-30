package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
)

func TestAdminClusterSuppliesGreenplumPolicies(t *testing.T) {
	policies, err := os.ReadFile("../../testdata/greenplum/greenplum_access.json")
	if err != nil {
		t.Fatal(err)
	}
	var policyGets atomic.Int32
	serve := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/service/plugins/secure/policies/download/gpdb_dev" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		// One full pass of failed downloads, regardless of the random start.
		if policyGets.Add(1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write(policies)
	}
	first := httptest.NewServer(http.HandlerFunc(serve))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(serve))
	defer second.Close()
	base, stop := startAuditPDP(t, "", "", "-admin-url", first.URL+", "+second.URL,
		"-admin-max-retry-attempts", "1", "-admin-retry-interval", "1ms", "-refresh", "1h")
	defer stop()
	raw := postAuditPDP(t, base, []byte(`{"user":{"name":"alice"},"access":{"resource":{"name":"table:analytics/public/orders"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}`))
	var result struct{ Decision string }
	if err := json.Unmarshal(raw, &result); err != nil || result.Decision != "ALLOW" || policyGets.Load() != 3 {
		t.Fatalf("policy downloads=%d, result=%s, error=%v", policyGets.Load(), raw, err)
	}
}
