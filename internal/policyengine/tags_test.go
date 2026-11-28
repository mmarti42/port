package policyengine

import (
	"slices"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/model"
)

func TestNormalizeTagPolicy(t *testing.T) {
	off := false
	foreign := model.PolicyItem{Accesses: []model.PolicyItemAccess{{Type: "hive:alter"}}, Roles: []string{"hive_owner"}}
	mixed := model.PolicyItem{Accesses: []model.PolicyItemAccess{{Type: "greenplum:select"}, {Type: "hive:select"}, {Type: "insert"}}}
	p := model.Policy{IsAuditEnabled: &off, PolicyItems: []model.PolicyItem{foreign}, DenyPolicyItems: []model.PolicyItem{mixed}}
	got, keep := NormalizeTagPolicy(p, "greenplum")
	if !keep || len(got.PolicyItems) != 0 || len(got.DenyPolicyItems) != 1 {
		t.Fatalf("unexpected pruning: %+v, keep %v", got, keep)
	}
	var names []string
	for _, a := range got.DenyPolicyItems[0].Accesses {
		names = append(names, a.Type)
	}
	if !slices.Equal(names, []string{"select", "insert"}) || p.DenyPolicyItems[0].Accesses[0].Type != "greenplum:select" {
		t.Fatalf("returned %v, original %v", names, p.DenyPolicyItems)
	}
	p.DenyPolicyItems = nil
	if _, keep := NormalizeTagPolicy(p, "greenplum"); keep {
		t.Fatal("kept empty non-audited tag policy")
	}
	p.IsAuditEnabled = nil
	if _, keep := NormalizeTagPolicy(p, "greenplum"); !keep {
		t.Fatal("removed default-audited tag policy")
	}
}

func TestTagResourcePriorityAndAudit(t *testing.T) {
	def := model.ServiceDef{Name: "greenplum", Resources: []model.ResourceDef{{Name: "table"}}, AccessTypes: []model.AccessTypeDef{{Name: "select"}}}
	tagDef := model.ServiceDef{Name: "tag", Resources: []model.ResourceDef{{Name: "tag"}}, AccessTypes: []model.AccessTypeDef{{Name: "hive:select"}, {Name: "greenplum:select"}}}
	on, off := true, false
	item := func(typ string) []model.PolicyItem {
		return []model.PolicyItem{{Groups: []string{"public"}, Accesses: []model.PolicyItemAccess{{Type: typ}}}}
	}
	for _, tc := range []struct {
		name                     string
		tagAllow, resAllow       bool
		tagPriority, resPriority int
		tagAccess, match         string
		allow                    bool
		id                       int64
		audit                    bool
	}{
		{"tag denial wins a tie", false, true, 0, 0, "greenplum:select", "SELF", false, 1, true},
		{"higher resource allow wins", false, true, 0, 1, "greenplum:select", "ANCESTOR", true, 2, true},
		{"equal resource deny overrides tag allow", true, false, 0, 0, "greenplum:select", "SELF", false, 2, true},
		{"tag override survives ordinary resource deny", true, false, 1, 0, "greenplum:select", "SELF", true, 1, true},
		{"foreign access leaves only tag audit", false, true, 1, 0, "hive:select", "SELF", true, 2, true},
		{"descendant tag cannot deny concrete parent", false, true, 1, 0, "greenplum:select", "DESCENDANT", true, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := model.Policy{ID: 2, Name: "table", IsAuditEnabled: &off, PolicyPriority: tc.resPriority, Resources: map[string]model.PolicyResource{"table": {Values: []string{"orders"}}}}
			tag := model.Policy{ID: 1, Name: "tag", IsAuditEnabled: &on, PolicyPriority: tc.tagPriority, Resources: map[string]model.PolicyResource{"tag": {Values: []string{"sensitive"}}}}
			if tc.resAllow {
				p.PolicyItems = item("select")
			} else {
				p.DenyPolicyItems = item("select")
			}
			if tc.tagAllow {
				tag.PolicyItems = item(tc.tagAccess)
			} else {
				tag.DenyPolicyItems = item(tc.tagAccess)
			}
			e, err := NewWithTags(def, []model.Policy{p}, nil, nil, tagDef, []model.Policy{tag})
			if err != nil {
				t.Fatal(err)
			}
			r := model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"table": "orders"}}}
			got, err := e.EvaluateWithTags(r, []model.TagForEval{{Type: "sensitive", MatchType: tc.match}})
			if err != nil || !got.IsAccessDetermined || got.IsAllowed != tc.allow || got.PolicyID != tc.id || got.IsAudited != tc.audit {
				t.Fatalf("result %+v, error %v", got, err)
			}
		})
	}
}

func TestExpiryTemplateAtBoundary(t *testing.T) {
	def := model.ServiceDef{Name: "greenplum", Resources: []model.ResourceDef{{Name: "table"}}, AccessTypes: []model.AccessTypeDef{{Name: "select"}}}
	tagDef := model.ServiceDef{Name: "tag", Resources: []model.ResourceDef{{Name: "tag"}}, AccessTypes: def.AccessTypes, PolicyConditions: []model.ConditionDef{
		{Name: "expired", Evaluator: "org.apache.ranger.plugin.conditionevaluator.RangerScriptTemplateConditionEvaluator", EvaluatorOptions: model.StringOptions{"scriptTemplate": "ctx.isAccessedAfter('expiry_date');"}},
	}}
	p := model.Policy{ID: 17, Resources: map[string]model.PolicyResource{"tag": {Values: []string{"expires"}}}, DenyPolicyItems: []model.PolicyItem{
		{Groups: []string{"public"}, Accesses: []model.PolicyItemAccess{{Type: "greenplum:select"}}, Conditions: []model.Condition{{Type: "expired", Values: []string{"yes"}}}},
	}}
	e, err := NewWithTags(def, nil, nil, nil, tagDef, []model.Policy{p})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		date  string
		delta time.Duration
		deny  bool
	}{
		{"2031/01/02", -time.Millisecond, false}, {"2031/01/02", 0, true}, {"2031-01-02T00:00:00.000Z", time.Millisecond, true}, {"bogus", -time.Hour, true}, {"", -time.Hour, true},
	} {
		// Equivalent to Java getUTCDateForLocalDate with both local offsets.
		_, offset := time.Now().In(time.Local).Zone()
		at := time.Date(2031, 1, 2, 0, 0, 0, 0, time.Local).Add(-time.Duration(offset)*time.Second + tc.delta)
		r := model.AccessRequest{User: "alice", AccessType: "select", AccessTime: &model.AccessTime{Time: at}, Resource: model.AccessResource{Elements: map[string]string{"table": "orders"}}}
		got, err := e.EvaluateWithTags(r, []model.TagForEval{{Type: "expires", MatchType: "ANCESTOR", Attributes: map[string]string{"expiry_date": tc.date}}})
		if err != nil || got.IsAllowed || got.IsAccessDetermined != tc.deny || (got.PolicyID == 17) != tc.deny || !got.IsAudited {
			t.Errorf("%s/%s: %+v, error %v", tc.date, tc.delta, got, err)
		}
	}
}
