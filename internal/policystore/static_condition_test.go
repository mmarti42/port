package policystore_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestStaticConditionAcrossDeltas(t *testing.T) {
	data, err := os.ReadFile("../../testdata/greenplum/requestscripts/syntax-lifecycle.json")
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		ServiceDef json.RawMessage
		Stages     []map[string]json.RawMessage
	}
	if err := json.Unmarshal(data, &suite); err != nil {
		t.Fatal(err)
	}
	store, err := policystore.New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	check := func(v policystore.View, rows json.RawMessage) {
		t.Helper()
		var queries [][]json.RawMessage
		if err := json.Unmarshal(rows, &queries); err != nil {
			t.Fatal(err)
		}
		for _, query := range queries {
			var resource string
			var id, version int64
			if err := json.Unmarshal(query[0], &resource); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(query[1], &id); err != nil {
				t.Fatal(err)
			}
			req := authz.Request{User: &authz.User{Name: "alice"}, Access: &authz.Access{
				Resource: &authz.Resource{Name: "database:" + resource}, Permissions: []string{"select"},
			}, Context: &authz.Context{ServiceName: "gpdb_dev"}}
			r, err := authz.Authorize(v, "gpdb_dev", req)
			if resource == "changing" && v.Versions().Policies == 2 {
				// The second version calls eval with a spread argument. Its
				// original Apache observation remains in the shared fixture.
				expectProductEvalDenial(t, r, err, 7101, 2)
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			p := r.Permissions["select"].Access.Policy
			if len(query) > 2 {
				if err := json.Unmarshal(query[2], &version); err != nil {
					t.Fatal(err)
				}
				if r.Decision != "ALLOW" || p.ID != id || p.Version == nil || *p.Version != version {
					t.Fatalf("%s: want ALLOW %d/%d, got %+v", resource, id, version, r)
				}
			} else if r.Decision != "DENY" || p.ID != -1 || p.Version != nil {
				t.Fatalf("%s: want DENY with no matching policy, got %+v", resource, r)
			}
			if len(query) > 3 {
				var mask, filter string
				if err := json.Unmarshal(query[3], &mask); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(query[4], &filter); err != nil {
					t.Fatal(err)
				}
				d := r.Permissions["select"]
				if d.DataMask == nil || d.DataMask.MaskedValue == nil || *d.DataMask.MaskedValue != mask ||
					d.RowFilter == nil || d.RowFilter.FilterExpr != filter {
					t.Fatalf("%s: want mask %q/filter %q, got %+v", resource, mask, filter, d)
				}
			}
		}
	}
	var firstView policystore.View
	var firstChecks, lastChecks json.RawMessage
	var initial []byte
	for i, stage := range suite.Stages {
		checks := stage["checks"]
		delete(stage, "checks")
		stage["serviceName"] = json.RawMessage(`"gpdb_dev"`)
		stage["serviceId"] = json.RawMessage("100")
		stage["serviceDef"] = suite.ServiceDef
		policy, err := json.Marshal(stage)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.InstallUpdate(store.View(), policystore.Documents{Policies: policy}); err != nil {
			t.Fatal(err)
		}
		check(store.View(), checks)
		lastChecks = checks
		if i == 0 {
			firstView, firstChecks = store.View(), checks
			initial = policy
		}
	}
	invalid := bytes.Replace(initial, []byte("ctx.setResult(true); var n = ;"), []byte("ctx.unknownHostMethod()"), 1)
	invalid = bytes.Replace(invalid, []byte(`"policyVersion":1`), []byte(`"policyVersion":4`), 1)
	if err := store.Install(invalid, nil); err == nil || !strings.Contains(err.Error(), "unsupported ctx method") {
		t.Fatalf("expected the unsupported binding in the template, got %v", err)
	}
	check(store.View(), lastChecks)
	check(firstView, firstChecks)
}
