package policystore

import (
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestDelegateAdminAndFallback(t *testing.T) {
	const doc = `{"serviceName":"gp","serviceDef":{"name":"greenplum","resources":[{"name":"database"}],"accessTypes":[{"name":"select"}],"policyConditions":[{"name":"script","evaluator":"org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}]},"policies":[{"id":12,"resources":{"database":{"values":["one"]}},"policyItems":[{"users":["owner"],"delegateAdmin":true,"conditions":[{"type":"script","values":["false"]}]}],"denyPolicyItems":[{"users":["suspended"],"accesses":[{"type":"select"}]}]}]}`
	store, _ := NewWithOptions("gp", Options{FallbackSupported: true})
	if err := store.Install([]byte(doc), nil); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		user, access, resource string
		allowed, determined    bool
	}{{"owner", "_admin", "one", true, true}, {"owner", "select", "one", false, false}, {"ordinary", "_admin", "one", false, false}, {"owner", "_admin", "two", false, false}, {"suspended", "select", "one", false, true}} {
		r := model.AccessRequest{User: test.user, AccessType: test.access, Resource: model.AccessResource{Elements: map[string]string{"database": test.resource}}}
		res, err := store.Evaluate(r)
		if err != nil || res.IsAllowed != test.allowed || res.IsAccessDetermined != test.determined {
			t.Fatalf("%+v: %+v %v", test, res, err)
		}
	}
}
