package policystore

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/resourceacl"
)

func scriptGateBool(v bool) *bool { return &v }

func scriptGateDefinition() model.ServiceDef {
	def := model.ServiceDef{Name: "greenplum", Resources: []model.ResourceDef{{Name: "database", IsValidLeaf: scriptGateBool(true)}}, AccessTypes: []model.AccessTypeDef{{Name: "select"}, {Name: "insert"}}, PolicyConditions: []model.ConditionDef{{Name: "expression", Evaluator: "org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}}}
	def.DataMaskDef = &model.TransformDef{Resources: def.Resources, AccessTypes: def.AccessTypes}
	def.RowFilterDef = &model.TransformDef{Resources: def.Resources, AccessTypes: def.AccessTypes}
	return def
}

func scriptGateItem(user, access, source string) model.PolicyItem {
	item := model.PolicyItem{Users: []string{user}, Accesses: []model.PolicyItemAccess{{Type: access}}}
	if source != "" {
		item.Conditions = []model.Condition{{Type: "expression", Values: []string{source}}}
	}
	return item
}

func scriptGatePolicy() model.Policy {
	version := int64(3)
	return model.Policy{ID: 17, Version: &version, Name: "restricted", Resources: map[string]model.PolicyResource{"database": {Values: []string{"protected"}}}, PolicyItems: []model.PolicyItem{scriptGateItem("alice", "select", "ctx.getUser() === 'alice'")}}
}

func scriptGateGrant() model.Policy {
	return model.Policy{ID: 18, Name: "competing", PolicyPriority: 100, Resources: map[string]model.PolicyResource{"database": {Values: []string{"*"}}}, PolicyItems: []model.PolicyItem{{Groups: []string{"public"}, Accesses: []model.PolicyItemAccess{{Type: "select"}, {Type: "insert"}}}}}
}

func scriptGateBytes(t *testing.T, def model.ServiceDef, version int64, policies ...model.Policy) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{"serviceName": "gpdb_dev", "serviceDef": def, "policyVersion": version, "policies": policies})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func scriptGateRequest() model.AccessRequest {
	return model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "protected"}}}
}

func assertScriptGate(t *testing.T, result model.AccessResult, err error, blocked bool) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if blocked {
		if result.IsAllowed || !result.IsAccessDetermined || result.Reason != "JavaScript execution is disabled" || result.PolicyID != 17 || result.PolicyVersion == nil || *result.PolicyVersion != 3 {
			t.Fatalf("expected policy 17/3 hard denial, got %+v", result)
		}
	} else if !result.IsAllowed || result.Reason != "" {
		t.Fatalf("expected unaffected grant, got %+v", result)
	}
}

func TestDisabledJavaScriptPolicyScopeAndPriority(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(*model.Policy, *model.AccessRequest)
		blocked bool
	}{
		{"higher priority cannot override", nil, true},
		{"eval inside literal constructor", func(p *model.Policy, _ *model.AccessRequest) {
			p.PolicyItems[0] = scriptGateItem("alice", "select", "true || Function(\"return eval('true')\")()")
		}, true},
		{"eval in an unused binding default", func(p *model.Policy, _ *model.AccessRequest) {
			p.PolicyItems[0] = scriptGateItem("alice", "select", "var [x=eval('true')]=[5]; true")
		}, true},
		{"another principal", func(_ *model.Policy, r *model.AccessRequest) { r.User = "bob" }, false},
		{"another access", func(_ *model.Policy, r *model.AccessRequest) { r.AccessType = "insert" }, false},
		{"another resource", func(_ *model.Policy, r *model.AccessRequest) { r.Resource.Elements["database"] = "other" }, false},
		{"script in another item", func(p *model.Policy, _ *model.AccessRequest) {
			p.PolicyItems = []model.PolicyItem{scriptGateItem("alice", "select", ""), scriptGateItem("bob", "insert", "false")}
		}, true},
		{"policy condition", func(p *model.Policy, _ *model.AccessRequest) {
			p.PolicyItems[0].Conditions = nil
			p.Conditions = []model.Condition{{Type: "expression", Values: []string{"if(false){eval('true')} false"}}}
		}, true},
		{"script in later condition value", func(p *model.Policy, _ *model.AccessRequest) {
			p.PolicyItems[0].Conditions[0].Values = []string{"", "false"}
		}, true},
		{"empty script condition", func(p *model.Policy, _ *model.AccessRequest) {
			p.PolicyItems[0].Conditions[0].Values = nil
		}, false},
		{"deny item", func(p *model.Policy, _ *model.AccessRequest) { p.DenyPolicyItems = p.PolicyItems; p.PolicyItems = nil }, true},
		{"allow exception cannot exempt", func(p *model.Policy, _ *model.AccessRequest) {
			p.AllowExceptions = []model.PolicyItem{scriptGateItem("alice", "select", "true")}
		}, true},
		{"deny exception cannot exempt", func(p *model.Policy, _ *model.AccessRequest) {
			p.DenyPolicyItems = p.PolicyItems
			p.PolicyItems = nil
			p.DenyExceptions = []model.PolicyItem{scriptGateItem("alice", "select", "true")}
		}, true},
		{"script in allow exception", func(p *model.Policy, _ *model.AccessRequest) {
			p.AllowExceptions = p.PolicyItems
			p.PolicyItems = []model.PolicyItem{scriptGateItem("alice", "select", "")}
		}, true},
		{"exception alone creates no subject scope", func(p *model.Policy, _ *model.AccessRequest) { p.AllowExceptions = p.PolicyItems; p.PolicyItems = nil }, false},
		{"audit only creates no subject scope", func(p *model.Policy, _ *model.AccessRequest) {
			p.Conditions = p.PolicyItems[0].Conditions
			p.PolicyItems = nil
		}, false},
		{"disabled policy", func(p *model.Policy, _ *model.AccessRequest) { value := false; p.IsEnabled = &value }, false},
		{"expired schedule", func(p *model.Policy, r *model.AccessRequest) {
			p.ValiditySchedules = []json.RawMessage{json.RawMessage(`{"startTime":"2020/01/01 00:00:00","endTime":"2020/01/02 00:00:00","timeZone":"UTC"}`)}
			r.AccessTime = &model.AccessTime{Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
		}, false},
		{"deny all else", func(p *model.Policy, r *model.AccessRequest) {
			p.IsDenyAllElse = true
			r.User = "bob"
			r.AccessType = "insert"
		}, true},
		{"superuser", func(_ *model.Policy, r *model.AccessRequest) { r.SuperUser = true }, true},
	} {
		for _, disable := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "/conditions", true: "/skip-conditions"}[disable], func(t *testing.T) {
				p, r := scriptGatePolicy(), scriptGateRequest()
				if tc.mutate != nil {
					tc.mutate(&p, &r)
				}
				store, err := NewWithOptions("gpdb_dev", Options{DisableCustomConditions: disable})
				if tc.name == "superuser" {
					store, err = NewWithOptions("gpdb_dev", Options{DisableCustomConditions: disable, SuperUsers: []string{"alice"}})
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Install(scriptGateBytes(t, scriptGateDefinition(), 1, p, scriptGateGrant()), nil); err != nil {
					t.Fatal(err)
				}
				for range 2 {
					got, err := store.Evaluate(r)
					assertScriptGate(t, got, err, tc.blocked)
				}
			})
		}
	}
}

func TestDisabledJavaScriptTagProjectionAndRepositoryShortCircuits(t *testing.T) {
	for _, kind := range []int{0, model.DataMask, model.RowFilter} {
		t.Run(map[int]string{0: "access", model.DataMask: "mask", model.RowFilter: "filter"}[kind], func(t *testing.T) {
			p := scriptGatePolicy()
			p.PolicyType = kind
			p.Resources = map[string]model.PolicyResource{"tag": {Values: []string{"PII"}}}
			selected := scriptGateItem("alice", "greenplum:select", "")
			pruned := scriptGateItem("bob", "hive:insert", "false")
			p.PolicyItems = nil
			text := "safe SQL"
			switch kind {
			case 0:
				p.PolicyItems = []model.PolicyItem{selected, pruned}
			case model.DataMask:
				mask := "CUSTOM"
				p.DataMaskPolicyItems = []model.TransformItem{{PolicyItem: selected, DataMaskInfo: &model.DataMaskInfo{DataMaskType: &mask, ValueExpr: &text}}, {PolicyItem: pruned, DataMaskInfo: &model.DataMaskInfo{DataMaskType: &mask, ValueExpr: &text}}}
			case model.RowFilter:
				p.RowFilterPolicyItems = []model.TransformItem{{PolicyItem: selected, RowFilterInfo: &model.RowFilterInfo{FilterExpr: &text}}, {PolicyItem: pruned, RowFilterInfo: &model.RowFilterInfo{FilterExpr: &text}}}
			}
			tagDef := model.ServiceDef{Name: "tag", Resources: []model.ResourceDef{{Name: "tag", IsValidLeaf: scriptGateBool(true)}}, AccessTypes: []model.AccessTypeDef{{Name: "greenplum:select"}, {Name: "hive:insert"}}, PolicyConditions: scriptGateDefinition().PolicyConditions}
			var doc map[string]any
			if err := json.Unmarshal(scriptGateBytes(t, scriptGateDefinition(), 1, scriptGateGrant()), &doc); err != nil {
				t.Fatal(err)
			}
			doc["tagPolicies"] = map[string]any{"serviceName": "gp_tags", "policyVersion": 1, "serviceDef": tagDef, "policies": []model.Policy{p}}
			data, _ := json.Marshal(doc)
			tags := []byte(`{"serviceName":"gpdb_dev","tagVersion":1,"tags":{"1":{"type":"PII"}},"serviceResources":[{"id":1,"serviceName":"gpdb_dev","resourceElements":{"database":{"values":["protected"]}}}],"resourceToTagIds":{"1":[1]}}`)
			store, _ := NewWithOptions("gpdb_dev", Options{SuperUsers: []string{"alice"}, DisableCustomConditions: true})
			if err := store.InstallDocuments(Documents{Policies: data, Tags: tags}); err != nil {
				t.Fatal(err)
			}
			got, err := store.Evaluate(scriptGateRequest())
			assertScriptGate(t, got, err, true)
			if kind != 0 {
				typed, err := store.EvaluateTransform(scriptGateRequest(), kind)
				assertScriptGate(t, typed.AccessResult, err, true)
			}
			r := scriptGateRequest()
			r.Resource.Elements["database"] = "other"
			got, err = store.Evaluate(r)
			assertScriptGate(t, got, err, false)
			r = scriptGateRequest()
			r.User = "bob"
			got, err = store.Evaluate(r)
			assertScriptGate(t, got, err, false)
		})
	}
}

func TestDisabledJavaScriptZoneDispatchAndEmptyAny(t *testing.T) {
	p := scriptGatePolicy()
	p.ZoneName = "restricted"
	var doc map[string]any
	if err := json.Unmarshal(scriptGateBytes(t, scriptGateDefinition(), 1, scriptGateGrant()), &doc); err != nil {
		t.Fatal(err)
	}
	doc["securityZones"] = map[string]any{"restricted": map[string]any{"zoneName": "restricted", "resources": []any{map[string]any{"database": []string{"protected"}}}, "policies": []model.Policy{p, scriptGateGrant()}}}
	data, _ := json.Marshal(doc)
	store, _ := New("gpdb_dev")
	if err := store.Install(data, nil); err != nil {
		t.Fatal(err)
	}
	r := scriptGateRequest()
	got, err := store.Evaluate(r)
	assertScriptGate(t, got, err, true)
	r.Resource.Elements["database"] = "other"
	got, err = store.Evaluate(r)
	assertScriptGate(t, got, err, false)
	r.Resource.Elements = map[string]string{}
	r.AccessType = "_any"
	got, err = store.Evaluate(r)
	assertScriptGate(t, got, err, true)
}

func TestDisabledJavaScriptSecurityZoneSelector(t *testing.T) {
	def := scriptGateDefinition()
	def.Resources = append(def.Resources, model.ResourceDef{Name: "table", Parent: "database", IsValidLeaf: scriptGateBool(true)})
	grant := scriptGateGrant()
	grant.Resources["table"] = model.PolicyResource{Values: []string{"*"}}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(scriptGateBytes(t, def, 1, grant), &doc); err != nil {
		t.Fatal(err)
	}
	doc["securityZones"] = json.RawMessage(`{"unresolved":{"zoneName":"unresolved","resources":[{"database":["protected"],"table":["${{ctx.getUser()}}"]}]}}`)
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	store, _ := NewWithOptions("gpdb_dev", Options{SuperUsers: []string{"alice"}})
	if err := store.Install(data, nil); err != nil {
		t.Fatal(err)
	}
	req := scriptGateRequest()
	req.Resource.Elements["table"] = "orders"
	const reason = "JavaScript execution is disabled"
	got, err := store.Evaluate(req)
	if err != nil || got.IsAllowed || !got.IsAccessDetermined || got.Reason != reason || got.PolicyID != -1 {
		t.Fatalf("access inside zone selector: %+v, %v", got, err)
	}
	for _, kind := range []int{model.DataMask, model.RowFilter} {
		got, err := store.EvaluateTransform(req, kind)
		if err != nil || got.IsAllowed || !got.IsAccessDetermined || got.Reason != reason || got.PolicyID != -1 {
			t.Fatalf("transform %d inside zone selector: %+v, %v", kind, got, err)
		}
	}
	acl, err := store.View().GetResourceACLs(req)
	right := acl.Groups["public"]["select"]
	if err != nil || !right.IsFinal || right.Result != resourceacl.Denied || right.Reason != reason || right.PolicyID != -1 {
		t.Fatalf("ACL inside zone selector: %+v, %v", acl, err)
	}
	req.Resource.Elements["database"] = "other"
	got, err = store.Evaluate(req)
	assertScriptGate(t, got, err, false)
}

func TestDisabledJavaScriptAcceptsPolicyWithoutExecutingSource(t *testing.T) {
	for _, source := range []string{
		"true", "false", "ctx.getUser() === 'alice'", "ctx.setResult(true)",
		"throw new Error('stop')", "function {", "/* comment */", "eval('true')",
	} {
		t.Run(source, func(t *testing.T) {
			p := scriptGatePolicy()
			p.PolicyItems[0] = scriptGateItem("alice", "select", source)
			store, _ := New("gpdb_dev")
			if err := store.Install(scriptGateBytes(t, scriptGateDefinition(), 1, p, scriptGateGrant()), nil); err != nil {
				t.Fatal(err)
			}
			got, err := store.Evaluate(scriptGateRequest())
			assertScriptGate(t, got, err, true)
		})
	}
}

func TestDisabledJavaScriptTemplateAndStandardCondition(t *testing.T) {
	def := scriptGateDefinition()
	def.PolicyConditions = []model.ConditionDef{
		{Name: "templated", Evaluator: "org.apache.ranger.plugin.conditionevaluator.RangerScriptTemplateConditionEvaluator", EvaluatorOptions: model.StringOptions{"scriptTemplate": "true"}},
		{Name: "action", Evaluator: "org.apache.ranger.plugin.conditionevaluator.RangerActionMatcher"},
	}
	p := scriptGatePolicy()
	p.PolicyItems[0].Conditions = []model.Condition{{Type: "action", Values: []string{"eval()"}}}
	template := p
	template.Resources = map[string]model.PolicyResource{"database": {Values: []string{"scripted"}}}
	template.PolicyItems = []model.PolicyItem{scriptGateItem("alice", "select", "")}
	template.PolicyItems[0].Conditions = []model.Condition{{Type: "templated", Values: []string{"no"}}}
	store, _ := New("gpdb_dev")
	if err := store.Install(scriptGateBytes(t, def, 1, p), nil); err != nil {
		t.Fatal(err)
	}
	req := scriptGateRequest()
	req.Action = "eval()"
	got, err := store.Evaluate(req)
	if err != nil || !got.IsAllowed || got.PolicyID != 17 || got.Reason != "" {
		t.Fatalf("native action match: %+v, %v", got, err)
	}
	req.Action = "other"
	got, err = store.Evaluate(req)
	if err != nil || got.IsAllowed || got.Reason != "" {
		t.Fatalf("native action mismatch: %+v, %v", got, err)
	}
	if err := store.Install(scriptGateBytes(t, def, 2, template, scriptGateGrant()), nil); err != nil {
		t.Fatal(err)
	}
	req.Resource.Elements["database"] = "scripted"
	got, err = store.Evaluate(req)
	assertScriptGate(t, got, err, true)
}

func TestDisabledJavaScriptDynamicSelectorIsConservative(t *testing.T) {
	for _, excluded := range []bool{false, true} {
		t.Run(map[bool]string{false: "included", true: "excluded"}[excluded], func(t *testing.T) {
			def := scriptGateDefinition()
			def.Resources = append(def.Resources, model.ResourceDef{Name: "table", Parent: "database", IsValidLeaf: scriptGateBool(true), MatcherOptions: model.StringOptions{"wildCard": "false"}})
			p := scriptGatePolicy()
			p.PolicyItems[0].Conditions = nil
			p.Resources["table"] = model.PolicyResource{Values: []string{"prefix_${{ctx.getUser()}}_suffix"}, IsExcludes: excluded}
			grant := scriptGateGrant()
			grant.Resources["table"] = model.PolicyResource{Values: []string{"any"}}
			store, _ := New("gpdb_dev")
			if err := store.Install(scriptGateBytes(t, def, 1, p, grant), nil); err != nil {
				t.Fatal(err)
			}
			r := scriptGateRequest()
			r.Resource.Elements["table"] = "any"
			got, err := store.Evaluate(r)
			assertScriptGate(t, got, err, true)
			r.Resource.Elements["database"] = "other"
			got, err = store.Evaluate(r)
			assertScriptGate(t, got, err, false)
		})
	}
}

func TestDisabledJavaScriptSubjectsAndImpliedAccess(t *testing.T) {
	for _, subject := range []string{"group", "role", "owner"} {
		t.Run(subject, func(t *testing.T) {
			p, r := scriptGatePolicy(), scriptGateRequest()
			p.PolicyItems[0].Users = nil
			var roles []byte
			switch subject {
			case "group":
				p.PolicyItems[0].Groups = []string{"staff"}
				r.UserGroups = []string{"staff"}
			case "role":
				p.PolicyItems[0].Roles = []string{"reader"}
				roles = []byte(`{"serviceName":"gpdb_dev","roleVersion":1,"rangerRoles":[{"name":"reader","users":[{"name":"alice"}]}]}`)
			case "owner":
				p.PolicyItems[0].Users = []string{"{OWNER}"}
				owner := "alice"
				r.Resource.OwnerUser = &owner
			}
			store, _ := New("gpdb_dev")
			if err := store.Install(scriptGateBytes(t, scriptGateDefinition(), 1, p, scriptGateGrant()), roles); err != nil {
				t.Fatal(err)
			}
			got, err := store.Evaluate(r)
			assertScriptGate(t, got, err, true)
			r.User = "bob"
			r.UserGroups = nil
			got, err = store.Evaluate(r)
			assertScriptGate(t, got, err, false)
		})
	}
	def := scriptGateDefinition()
	def.AccessTypes[0].ImpliedGrants = []string{"insert"}
	p := scriptGatePolicy()
	p.AdditionalResources = []map[string]model.PolicyResource{{"database": {Values: []string{"archive"}}}}
	store, _ := New("gpdb_dev")
	if err := store.Install(scriptGateBytes(t, def, 1, p, scriptGateGrant()), nil); err != nil {
		t.Fatal(err)
	}
	r := scriptGateRequest()
	r.Resource.Elements["database"] = "archive"
	r.AccessType = "insert"
	got, err := store.Evaluate(r)
	assertScriptGate(t, got, err, true)
	r.AccessType = "_any"
	got, err = store.Evaluate(r)
	assertScriptGate(t, got, err, true)
	// A resource with expression replacement disabled remains a literal.
	def.Resources[0].MatcherOptions = model.StringOptions{"replaceReqExpressions": "false"}
	p = scriptGatePolicy()
	p.PolicyItems[0].Conditions = nil
	p.Resources["database"] = model.PolicyResource{Values: []string{"${{true}}"}}
	store, _ = New("gpdb_dev")
	if err := store.Install(scriptGateBytes(t, def, 1, p, scriptGateGrant()), nil); err != nil {
		t.Fatal(err)
	}
	got, err = store.Evaluate(scriptGateRequest())
	assertScriptGate(t, got, err, false)
}

func TestDisabledJavaScriptUsesTypedResourceMatcherOptions(t *testing.T) {
	for _, kind := range []int{model.DataMask, model.RowFilter} {
		for _, typedExpressions := range []bool{false, true} {
			def := scriptGateDefinition()
			base, overlay := def.Resources[0], def.Resources[0]
			flag := map[bool]string{false: "false", true: "true"}
			base.MatcherOptions = model.StringOptions{"replaceReqExpressions": flag[!typedExpressions]}
			overlay.MatcherOptions = model.StringOptions{"replaceReqExpressions": flag[typedExpressions]}
			def.Resources = []model.ResourceDef{base}
			typed := def.RowFilterDef
			if kind == model.DataMask {
				typed = def.DataMaskDef
			}
			typed.Resources = []model.ResourceDef{overlay}

			p := scriptGatePolicy()
			p.Resources["database"] = model.PolicyResource{Values: []string{"${{true}}"}}
			p.PolicyItems = nil
			p.PolicyType = kind
			item := model.TransformItem{PolicyItem: scriptGateItem("alice", "select", "")}
			if kind == model.RowFilter {
				text := "x > 0"
				item.RowFilterInfo = &model.RowFilterInfo{FilterExpr: &text}
				p.RowFilterPolicyItems = []model.TransformItem{item}
			} else {
				mask := "CUSTOM"
				item.DataMaskInfo = &model.DataMaskInfo{DataMaskType: &mask}
				p.DataMaskPolicyItems = []model.TransformItem{item}
			}
			store, _ := New("gpdb_dev")
			if err := store.Install(scriptGateBytes(t, def, 1, p, scriptGateGrant()), nil); err != nil {
				t.Fatal(err)
			}
			got, err := store.Evaluate(scriptGateRequest())
			assertScriptGate(t, got, err, typedExpressions)
		}
	}
}

func TestDisabledJavaScriptTypedBlocksAccessAndOtherTypedEntryPoints(t *testing.T) {
	for _, tc := range []struct {
		kind  int
		field string
	}{
		{model.DataMask, "item-condition"},
		{model.DataMask, "mask-condition"},
		{model.DataMask, "mask-value"},
		{model.RowFilter, "item-condition"},
		{model.RowFilter, "filter"},
	} {
		t.Run(map[int]string{model.DataMask: "mask", model.RowFilter: "filter"}[tc.kind]+"/"+tc.field, func(t *testing.T) {
			p := scriptGatePolicy()
			p.PolicyType = tc.kind
			p.PolicyItems = nil
			item := model.TransformItem{PolicyItem: scriptGateItem("alice", "select", "")}
			sql, expression := "amount > 0", "${{true}}"
			if tc.field == "item-condition" {
				item.PolicyItem = scriptGateItem("alice", "select", "true")
			}
			if tc.kind == model.DataMask {
				mask := "CUSTOM"
				item.DataMaskInfo = &model.DataMaskInfo{DataMaskType: &mask, ConditionExpr: &sql, ValueExpr: &sql}
				if tc.field == "mask-condition" {
					item.DataMaskInfo.ConditionExpr = &expression
				}
				if tc.field == "mask-value" {
					item.DataMaskInfo.ValueExpr = &expression
				}
				p.DataMaskPolicyItems = []model.TransformItem{item}
			} else {
				item.RowFilterInfo = &model.RowFilterInfo{FilterExpr: &sql}
				if tc.field == "filter" {
					item.RowFilterInfo.FilterExpr = &expression
				}
				p.RowFilterPolicyItems = []model.TransformItem{item}
			}
			store, _ := NewWithOptions("gpdb_dev", Options{DisableCustomConditions: true})
			if err := store.Install(scriptGateBytes(t, scriptGateDefinition(), 1, p, scriptGateGrant()), nil); err != nil {
				t.Fatal(err)
			}
			r := scriptGateRequest()
			got, err := store.Evaluate(r)
			assertScriptGate(t, got, err, true)
			for _, target := range []int{model.DataMask, model.RowFilter} {
				got, err := store.EvaluateTransform(r, target)
				assertScriptGate(t, got.AccessResult, err, true)
				if got.MaskType != nil || got.MaskValue != nil || got.MaskCondition != nil || got.FilterExpr != nil {
					t.Fatalf("denied transform returned SQL: %+v", got)
				}
			}
			r.User = "bob"
			got, err = store.Evaluate(r)
			assertScriptGate(t, got, err, false)
		})
	}
}

func TestDisabledJavaScriptPreservesPlainSQL(t *testing.T) {
	for _, kind := range []int{model.RowFilter, model.DataMask} {
		p := scriptGatePolicy()
		p.PolicyType = kind
		p.PolicyItems = nil
		item := model.TransformItem{PolicyItem: scriptGateItem("alice", "select", "")}
		filter, mask, value := "eval(column) > 0", "CUSTOM", "lower({col})"
		if kind == model.RowFilter {
			item.RowFilterInfo = &model.RowFilterInfo{FilterExpr: &filter}
			p.RowFilterPolicyItems = []model.TransformItem{item}
		} else {
			item.DataMaskInfo = &model.DataMaskInfo{DataMaskType: &mask, ConditionExpr: &filter, ValueExpr: &value}
			p.DataMaskPolicyItems = []model.TransformItem{item}
		}
		store, _ := New("gpdb_dev")
		if err := store.Install(scriptGateBytes(t, scriptGateDefinition(), 1, p, scriptGateGrant()), nil); err != nil {
			t.Fatal(err)
		}
		got, err := store.Evaluate(scriptGateRequest())
		assertScriptGate(t, got, err, false)
		typed, err := store.EvaluateTransform(scriptGateRequest(), kind)
		if err != nil || !typed.IsAllowed || typed.Reason != "" {
			t.Fatalf("ordinary SQL changed: %+v %v", typed, err)
		}
		if kind == model.RowFilter && (typed.FilterExpr == nil || *typed.FilterExpr != filter) {
			t.Fatalf("row filter changed: %+v", typed)
		}
		if kind == model.DataMask && (typed.MaskType == nil || *typed.MaskType != mask || typed.MaskValue == nil || *typed.MaskValue != value || typed.MaskCondition == nil || *typed.MaskCondition != filter) {
			t.Fatalf("data mask changed: %+v", typed)
		}
	}
}

func TestDisabledJavaScriptDeltaAndCache(t *testing.T) {
	options := Options{CacheFile: filepath.Join(t.TempDir(), "snapshot.json")}
	store, _ := NewWithOptions("gpdb_dev", options)
	p := scriptGatePolicy()
	p.PolicyItems[0].Conditions = nil
	if err := store.Install(scriptGateBytes(t, scriptGateDefinition(), 1, p, scriptGateGrant()), nil); err != nil {
		t.Fatal(err)
	}
	held := store.View()
	p = scriptGatePolicy()
	update := func(version int64, policy model.Policy) {
		t.Helper()
		type deltaPolicy struct {
			model.Policy
			ServiceType string `json:"serviceType"`
		}
		delta, err := json.Marshal(map[string]any{"serviceName": "gpdb_dev", "serviceDef": scriptGateDefinition(), "policyVersion": version, "policyDeltas": []any{map[string]any{"changeType": 1, "policy": deltaPolicy{policy, "greenplum"}}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := store.InstallUpdate(store.View(), Documents{Policies: delta}); err != nil {
			t.Fatal(err)
		}
	}
	update(2, p)
	got, err := store.Evaluate(scriptGateRequest())
	assertScriptGate(t, got, err, true)
	got, err = held.Evaluate(scriptGateRequest())
	assertScriptGate(t, got, err, false)
	restored, _ := NewWithOptions("gpdb_dev", options)
	if err := restored.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	got, err = restored.Evaluate(scriptGateRequest())
	assertScriptGate(t, got, err, true)
	p.PolicyItems[0].Conditions = nil
	update(3, p)
	got, err = store.Evaluate(scriptGateRequest())
	assertScriptGate(t, got, err, false)
}
