package policyevaluator

import (
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestJavaPolicyNameOrder(t *testing.T) {
	for _, pair := range [][2]string{{"a", "aa"}, {"orders", "БД"}, {"p\ud7ff", "p\U00010000"}, {"p\U00010000", "p\ue000"}, {"p\U0010ffff", "p\uffff"}, {"p\U00010000", "p\U00010400"}} {
		a, b := &RangerDefaultPolicyEvaluator{name: pair[0]}, &RangerDefaultPolicyEvaluator{name: pair[1]}
		if Compare(a, b) >= 0 || Compare(b, a) <= 0 || CompareTransform(&TransformPolicy{RangerDefaultPolicyEvaluator: a}, &TransformPolicy{RangerDefaultPolicyEvaluator: b}) >= 0 {
			t.Fatalf("expected Java order %q before %q", a.name, b.name)
		}
	}
}

func TestAccessScoreIgnoresMarkerCount(t *testing.T) {
	s, err := NewServiceSchema(model.ServiceDef{AccessTypes: []model.AccessTypeDef{{Name: "select"}, {Name: "update"}, {Name: "insert"}, {Name: "delete"}}, MarkerAccessTypes: []model.AccessTypeDef{{Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "d"}}})
	if err != nil {
		t.Fatal(err)
	}
	a := model.Policy{PolicyItems: []model.PolicyItem{{Users: []string{"alice"}, Accesses: []model.PolicyItemAccess{{Type: "select"}, {Type: "update"}}}}}
	b := model.Policy{PolicyItems: []model.PolicyItem{{Users: []string{"alice", "bob", "c", "d", "e", "f"}, Accesses: []model.PolicyItemAccess{{Type: "select"}}}}}
	var first, second RangerDefaultPolicyEvaluator
	first.initializeOrder(a, s)
	second.initializeOrder(b, s)
	if first.order != 9961 || second.order != 9963 {
		t.Fatalf("unexpected Java scores %d and %d", first.order, second.order)
	}
}
