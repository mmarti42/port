package policyengine

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestApacheConditions(t *testing.T) {
	for name, count := range map[string]int{"test_policyengine_conditions": 19, "test_policyengine_policylevel_conditions": 4} {
		raw, err := os.ReadFile("../../testdata/apache/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			ServiceDef model.ServiceDef
			Policies   []model.Policy
			Tests      []struct {
				Name    string
				Request model.AccessRequest
				Result  model.AccessResult
			}
		}
		if err = json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Tests) != count {
			t.Fatalf("%s: %d cases", name, len(doc.Tests))
		}
		engine, err := New(doc.ServiceDef, doc.Policies, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range doc.Tests {
			t.Run(name+"/"+tc.Name, func(t *testing.T) {
				got, err := engine.Evaluate(tc.Request)
				// Apache TestPolicyEngine asserts these two fields. The differential
				// runner separately compares the IDs emitted by the actual Java engine.
				if err != nil || got.IsAllowed != tc.Result.IsAllowed || got.IsAudited != tc.Result.IsAudited {
					t.Fatalf("%+v, %v; expected %+v", got, err, tc.Result)
				}
			})
		}
	}
}
