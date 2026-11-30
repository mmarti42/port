package policyengine

import (
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestMixedRepositoryWithoutAnyAccessEvaluator(t *testing.T) {
	def := model.ServiceDef{Resources: []model.ResourceDef{{Name: "column"}}, AccessTypes: []model.AccessTypeDef{{Name: "select"}}}
	engine, err := New(def, []model.Policy{{ID: 28, PolicyType: model.DataMask}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := engine.Evaluate(model.AccessRequest{AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"column": "id"}}})
	if err != nil || !got.IsAccessDetermined || got.IsAudited || got.IsAllowed || got.PolicyID != -1 {
		t.Fatalf("%+v, %v", got, err)
	}
	if _, err = New(def, []model.Policy{{ID: 29, PolicyType: 99}}, nil, nil); err == nil {
		t.Fatal("accepted unknown policy type")
	}
}

func TestDecisionAndAuditAreIndependent(t *testing.T) {
	schema := model.ServiceDef{Resources: []model.ResourceDef{{Name: "database"}}, AccessTypes: []model.AccessTypeDef{{Name: "select"}}}
	public := model.PolicyItem{Accesses: []model.PolicyItemAccess{{Type: "select"}}, Groups: []string{"public"}}
	guest := model.PolicyItem{Accesses: public.Accesses, Users: []string{"guest"}}
	resource := map[string]model.PolicyResource{"database": {Values: []string{"*"}}}
	off, version := false, int64(41)
	allow := model.Policy{ID: 2, Name: "grant", PolicyItems: []model.PolicyItem{public}, Resources: resource, Version: &version, IsAuditEnabled: &off}
	deny := model.Policy{ID: 3, Name: "deny", DenyPolicyItems: []model.PolicyItem{guest}, Resources: resource, IsAuditEnabled: &off}
	audit := model.Policy{ID: 4, Name: "audit", Resources: map[string]model.PolicyResource{"database": {Values: []string{"audit_?"}}}, PolicyPriority: -1}
	engine, err := New(schema, []model.Policy{allow, audit, deny}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		db, user         string
		id               int64
		allowed, audited bool
	}{
		{"sales", "guest", 3, false, false}, {"AUDIT_x", "guest", 3, false, true},
		{"sales", "reader", 2, true, false}, {"AUDIT_x", "reader", 2, true, true},
	} {
		r := model.AccessRequest{User: tc.user, AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": tc.db}}}
		got, err := engine.Evaluate(r)
		if err != nil || got.PolicyID != tc.id || !got.IsAccessDetermined || got.IsAllowed != tc.allowed || got.IsAudited != tc.audited {
			t.Errorf("%s/%s: %+v, error %v", tc.db, tc.user, got, err)
		}
		if tc.id == 2 {
			if got.PolicyVersion == nil || *got.PolicyVersion != 41 {
				t.Fatalf("version=%v", got.PolicyVersion)
			}
			*got.PolicyVersion = 99
		}
	}
}

func TestScriptRunsJavaScriptAndExposesBindingErrors(t *testing.T) {
	def := model.ServiceDef{Resources: []model.ResourceDef{{Name: "database"}}, AccessTypes: []model.AccessTypeDef{{Name: "select"}},
		PolicyConditions: []model.ConditionDef{{Name: "expression", Evaluator: "org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}}}
	request := model.AccessRequest{User: "user", UserGroups: []string{"readers"}, AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "sales"}}}
	for _, tc := range []struct {
		script    string
		allow     bool
		errorText string
	}{
		{"['analyst','auditor'].some(role => IS_IN_ROLE(role)) && !IS_IN_GROUP('admins')", true, ""},
		{"ctx.setResult(IS_IN_ROLE('analyst')); 100", true, ""},
		{"ctx.setResult(true); false", false, ""},
		{"try { ctx.getUnsupportedTag() } catch (err) {}; true", true, ""},
		{"try { ctx.hashCode() } catch (err) {}; true", false, "unsupported Ranger script binding"},
		{"try { ctx.logInfo('probe') } catch (err) {}; true", true, ""},
		{"NOT_A_RANGER_METHOD()", false, ""},
		{"Packages", false, "ReferenceError"},
	} {
		t.Run(tc.script, func(t *testing.T) {
			p := model.Policy{ID: 5, Resources: map[string]model.PolicyResource{"database": {Values: []string{"sales"}}}, IsDenyAllElse: true,
				PolicyItems: []model.PolicyItem{{Accesses: []model.PolicyItemAccess{{Type: "select"}}, Groups: []string{"public"}, Conditions: []model.Condition{{Type: "expression", Values: []string{tc.script}}}}}}
			engine, err := New(def, []model.Policy{p}, nil, map[string][]string{"readers": {"analyst"}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := engine.Evaluate(request)
			if tc.errorText != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errorText) {
					t.Fatalf("expected %q in error, got %+v, %v", tc.errorText, got, err)
				}
				return
			}
			if err != nil || got.IsAllowed != tc.allow || got.PolicyID != 5 {
				t.Errorf("got %+v, %v", got, err)
			}
		})
	}
}

func TestAnyEvaluatesServiceAccessesAndDescendantDenials(t *testing.T) {
	def := model.ServiceDef{
		Resources:   []model.ResourceDef{{Name: "database"}, {Name: "table", Parent: "database"}},
		AccessTypes: []model.AccessTypeDef{{Name: "select"}, {Name: "insert"}},
	}
	items := func(access string) []model.PolicyItem {
		return []model.PolicyItem{{Groups: []string{"public"}, Accesses: []model.PolicyItemAccess{{Type: access}}}}
	}
	policy := model.Policy{ID: 41, PolicyItems: items("select"), DenyPolicyItems: items("insert"),
		Resources: map[string]model.PolicyResource{"database": {Values: []string{"db"}}, "table": {Values: []string{"orders"}}},
	}
	engine, err := New(def, []model.Policy{policy}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := engine.Evaluate(model.AccessRequest{User: "alice", AccessType: "_any"})
	if err != nil || !empty.IsAllowed || empty.PolicyID != 41 {
		t.Fatalf("_any on empty resource: %+v, %v", empty, err)
	}
	honorDeny := false
	for _, tc := range []struct {
		access, scope    string
		ignore           *bool
		allowed, audited bool
		policyID         int64
	}{
		{"", "", nil, true, true, 41},
		{"_any", "", &honorDeny, false, true, 41},
		{"select", "SELF", nil, false, false, -1},
		{"select", "SELF_OR_DESCENDANTS", nil, true, true, 41},
		{"insert", "SELF_OR_DESCENDANTS", nil, false, true, -1},
		{"insert", "SELF_OR_DESCENDANTS", &honorDeny, false, true, 41},
	} {
		r := model.AccessRequest{User: "alice", AccessType: tc.access, ResourceMatchingScope: tc.scope, IsDescendantDenyIgnored: tc.ignore, Resource: model.AccessResource{Elements: map[string]string{"database": "db"}}}
		got, err := engine.Evaluate(r)
		if err != nil || got.IsAllowed != tc.allowed || got.IsAudited != tc.audited || got.PolicyID != tc.policyID {
			t.Errorf("%s/%s (ignoreDescendantDeny=%t): got %+v, %v", tc.access, tc.scope, r.IgnoreDescendantDeny(), got, err)
		}
	}
}
