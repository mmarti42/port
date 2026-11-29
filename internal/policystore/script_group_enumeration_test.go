package policystore_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestGreenplumGroupHostControls(t *testing.T) {
	// GroupEnumerationOracle constructs its request directly in Java.
	checkScriptPolicies(t, "group-host-controls.json", authz.Authorize)
}

func TestOrdinaryGroupLoopsKeepEvalPolicyDenial(t *testing.T) {
	base, err := os.ReadFile("../../testdata/greenplum/requestscripts/group-ordinary/policies.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, loop := range []string{"for(var k in ctx.getUserGroups())", "for(let g of ctx.getUserGroups())", "for(const g of ctx.getUserGroups())"} {
		for _, groups := range [][]string{nil, {"staff"}} {
			var document map[string]any
			if err := json.Unmarshal(base, &document); err != nil {
				t.Fatal(err)
			}
			policy := document["policies"].([]any)[0].(map[string]any)
			document["policies"] = []any{policy}
			condition := policy["policyItems"].([]any)[0].(map[string]any)["conditions"].([]any)[0].(map[string]any)
			condition["values"] = []string{"ctx.setResult(true);" + loop + "{eval('true')};true"}
			raw, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			store, err := policystore.New("gpdb_dev")
			if err != nil {
				t.Fatal(err)
			}
			if err = store.Install(raw, nil); err != nil {
				t.Fatal(err)
			}
			request := authz.Request{User: &authz.User{Name: "reader", Groups: groups}, Access: &authz.Access{Resource: &authz.Resource{Name: "database:keys-count"}, Permissions: []string{"select"}}, Context: &authz.Context{ServiceName: "gpdb_dev"}}
			result, err := authz.Authorize(store.View(), "gpdb_dev", request)
			expectProductEvalDenial(t, result, err, 67501, 1)
		}
	}
}
