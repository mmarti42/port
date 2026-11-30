package policystore

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
)

func evalGateBool(v bool) *bool { return &v }

func evalGateDefinition() model.ServiceDef {
	def := model.ServiceDef{Name: "greenplum", Resources: []model.ResourceDef{{Name: "database", IsValidLeaf: evalGateBool(true)}}, AccessTypes: []model.AccessTypeDef{{Name: "select"}, {Name: "insert"}}, PolicyConditions: []model.ConditionDef{{Name: "expression", Evaluator: "org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}}}
	def.DataMaskDef = &model.TransformDef{Resources: def.Resources, AccessTypes: def.AccessTypes}
	def.RowFilterDef = &model.TransformDef{Resources: def.Resources, AccessTypes: def.AccessTypes}
	return def
}

func evalGateItem(user, access, source string) model.PolicyItem {
	item := model.PolicyItem{Users: []string{user}, Accesses: []model.PolicyItemAccess{{Type: access}}}
	if source != "" {
		item.Conditions = []model.Condition{{Type: "expression", Values: []string{source}}}
	}
	return item
}

func evalGatePolicy() model.Policy {
	version := int64(3)
	return model.Policy{ID: 17, Version: &version, Name: "restricted", Resources: map[string]model.PolicyResource{"database": {Values: []string{"protected"}}}, PolicyItems: []model.PolicyItem{evalGateItem("alice", "select", "eval('true')")}}
}

func evalGateGrant() model.Policy {
	return model.Policy{ID: 18, Name: "competing", PolicyPriority: 100, Resources: map[string]model.PolicyResource{"database": {Values: []string{"*"}}}, PolicyItems: []model.PolicyItem{{Groups: []string{"public"}, Accesses: []model.PolicyItemAccess{{Type: "select"}, {Type: "insert"}}}}}
}

func evalGateBytes(t *testing.T, def model.ServiceDef, version int64, policies ...model.Policy) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{"serviceName": "gpdb_dev", "serviceDef": def, "policyVersion": version, "policies": policies})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func evalGateRequest() model.AccessRequest {
	return model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "protected"}}}
}

func assertEvalGate(t *testing.T, result model.AccessResult, err error, blocked bool) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if blocked {
		if result.IsAllowed || !result.IsAccessDetermined || result.Reason != policyevaluator.ErrEvalDisabled.Error() || result.PolicyID != 17 || result.PolicyVersion == nil || *result.PolicyVersion != 3 {
			t.Fatalf("expected policy 17/3 hard denial, got %+v", result)
		}
	} else if !result.IsAllowed || result.Reason != "" {
		t.Fatalf("expected unaffected grant, got %+v", result)
	}
}

func TestDisabledEvalPolicyScopeAndPriority(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(*model.Policy, *model.AccessRequest)
		blocked bool
	}{
		{"higher priority cannot override", nil, true},
		{"eval inside literal constructor", func(p *model.Policy, _ *model.AccessRequest) {
			p.PolicyItems[0] = evalGateItem("alice", "select", "true || Function(\"return eval('true')\")()")
		}, true},
		{"eval in an unused binding default", func(p *model.Policy, _ *model.AccessRequest) {
			p.PolicyItems[0] = evalGateItem("alice", "select", "var [x=eval('true')]=[5]; true")
		}, true},
		{"another principal", func(_ *model.Policy, r *model.AccessRequest) { r.User = "bob" }, false},
		{"another access", func(_ *model.Policy, r *model.AccessRequest) { r.AccessType = "insert" }, false},
		{"another resource", func(_ *model.Policy, r *model.AccessRequest) { r.Resource.Elements["database"] = "other" }, false},
		{"eval in another item", func(p *model.Policy, _ *model.AccessRequest) {
			p.PolicyItems = []model.PolicyItem{evalGateItem("alice", "select", "true"), evalGateItem("bob", "insert", "function unused(){eval('true')} true")}
		}, true},
		{"policy condition", func(p *model.Policy, _ *model.AccessRequest) {
			p.PolicyItems[0].Conditions = nil
			p.Conditions = []model.Condition{{Type: "expression", Values: []string{"if(false){eval('true')} false"}}}
		}, true},
		{"deny item", func(p *model.Policy, _ *model.AccessRequest) { p.DenyPolicyItems = p.PolicyItems; p.PolicyItems = nil }, true},
		{"allow exception cannot exempt", func(p *model.Policy, _ *model.AccessRequest) {
			p.AllowExceptions = []model.PolicyItem{evalGateItem("alice", "select", "true")}
		}, true},
		{"deny exception cannot exempt", func(p *model.Policy, _ *model.AccessRequest) {
			p.DenyPolicyItems = p.PolicyItems
			p.PolicyItems = nil
			p.DenyExceptions = []model.PolicyItem{evalGateItem("alice", "select", "true")}
		}, true},
		{"eval in allow exception", func(p *model.Policy, _ *model.AccessRequest) {
			p.AllowExceptions = p.PolicyItems
			p.PolicyItems = []model.PolicyItem{evalGateItem("alice", "select", "true")}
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
				p, r := evalGatePolicy(), evalGateRequest()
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
				if err := store.Install(evalGateBytes(t, evalGateDefinition(), 1, p, evalGateGrant()), nil); err != nil {
					t.Fatal(err)
				}
				for range 2 {
					got, err := store.Evaluate(r)
					assertEvalGate(t, got, err, tc.blocked)
				}
			})
		}
	}
}

func TestDisabledEvalTagProjectionAndRepositoryShortCircuits(t *testing.T) {
	for _, kind := range []int{0, model.DataMask, model.RowFilter} {
		t.Run(map[int]string{0: "access", model.DataMask: "mask", model.RowFilter: "filter"}[kind], func(t *testing.T) {
			p := evalGatePolicy()
			p.PolicyType = kind
			p.Resources = map[string]model.PolicyResource{"tag": {Values: []string{"PII"}}}
			selected := evalGateItem("alice", "greenplum:select", "true")
			pruned := evalGateItem("bob", "hive:insert", "eval('true')")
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
			tagDef := model.ServiceDef{Name: "tag", Resources: []model.ResourceDef{{Name: "tag", IsValidLeaf: evalGateBool(true)}}, AccessTypes: []model.AccessTypeDef{{Name: "greenplum:select"}, {Name: "hive:insert"}}, PolicyConditions: evalGateDefinition().PolicyConditions}
			var doc map[string]any
			if err := json.Unmarshal(evalGateBytes(t, evalGateDefinition(), 1, evalGateGrant()), &doc); err != nil {
				t.Fatal(err)
			}
			doc["tagPolicies"] = map[string]any{"serviceName": "gp_tags", "policyVersion": 1, "serviceDef": tagDef, "policies": []model.Policy{p}}
			data, _ := json.Marshal(doc)
			tags := []byte(`{"serviceName":"gpdb_dev","tagVersion":1,"tags":{"1":{"type":"PII"}},"serviceResources":[{"id":1,"serviceName":"gpdb_dev","resourceElements":{"database":{"values":["protected"]}}}],"resourceToTagIds":{"1":[1]}}`)
			store, _ := NewWithOptions("gpdb_dev", Options{SuperUsers: []string{"alice"}, DisableCustomConditions: true})
			if err := store.InstallDocuments(Documents{Policies: data, Tags: tags}); err != nil {
				t.Fatal(err)
			}
			got, err := store.Evaluate(evalGateRequest())
			assertEvalGate(t, got, err, true)
			if kind != 0 {
				typed, err := store.EvaluateTransform(evalGateRequest(), kind)
				assertEvalGate(t, typed.AccessResult, err, true)
			}
			r := evalGateRequest()
			r.Resource.Elements["database"] = "other"
			got, err = store.Evaluate(r)
			assertEvalGate(t, got, err, false)
			r = evalGateRequest()
			r.User = "bob"
			got, err = store.Evaluate(r)
			assertEvalGate(t, got, err, false)
		})
	}
}

func TestDisabledEvalZoneDispatchAndEmptyAny(t *testing.T) {
	p := evalGatePolicy()
	p.ZoneName = "restricted"
	var doc map[string]any
	if err := json.Unmarshal(evalGateBytes(t, evalGateDefinition(), 1, evalGateGrant()), &doc); err != nil {
		t.Fatal(err)
	}
	doc["securityZones"] = map[string]any{"restricted": map[string]any{"zoneName": "restricted", "resources": []any{map[string]any{"database": []string{"protected"}}}, "policies": []model.Policy{p, evalGateGrant()}}}
	data, _ := json.Marshal(doc)
	store, _ := New("gpdb_dev")
	if err := store.Install(data, nil); err != nil {
		t.Fatal(err)
	}
	r := evalGateRequest()
	got, err := store.Evaluate(r)
	assertEvalGate(t, got, err, true)
	r.Resource.Elements["database"] = "other"
	got, err = store.Evaluate(r)
	assertEvalGate(t, got, err, false)
	r.Resource.Elements = map[string]string{}
	r.AccessType = "_any"
	got, err = store.Evaluate(r)
	assertEvalGate(t, got, err, true)
}

func TestDisabledEvalGlobalLookupBoundary(t *testing.T) {
	// Object receivers have an isolated JS runtime on every call, including
	// the potential-eval probe. Ordinary methods named eval are not the builtin.
	for _, source := range []string{"var obj={n:0,read:function(){this.n+=1;return this.n}}; obj.read()===1", "var obj={eval:function(){return true}}; obj.eval()"} {
		store, _ := New("gpdb_dev")
		if err := store.Install(scriptPolicy(source), nil); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			got, err := store.Evaluate(functionRequest())
			if err != nil || !got.IsAllowed || got.Reason != "" {
				t.Fatalf("ordinary object receiver changed: %s %+v %v", source, got, err)
			}
		}
	}
	// Supported direct builtin references, including aliases and a dead
	// function, install successfully and produce a policy denial.
	for _, source := range []string{"var f=eval; true", "function unused(){return eval} true", "typeof eval === 'function'", "try {eval('true')} catch(e){} true"} {
		store, _ := New("gpdb_dev")
		if err := store.Install(scriptPolicy(source), nil); err != nil {
			t.Fatalf("%s: %v", source, err)
		}
		got, err := store.Evaluate(functionRequest())
		if err != nil || got.IsAllowed || got.Reason != policyevaluator.ErrEvalDisabled.Error() {
			t.Fatalf("%s: %+v %v", source, got, err)
		}
	}
	// No additional global/host API is opened to make computed names execute.
	store, _ := New("gpdb_dev")
	const dynamicLookup = "var key=String(ctx.getRequestData()); globalThis[key]; true"
	if err := store.Install(scriptPolicy(dynamicLookup), nil); err == nil {
		t.Fatal("unsupported globalThis snapshot unexpectedly accepted")
	}
	skipping, _ := NewWithOptions("gpdb_dev", Options{DisableCustomConditions: true})
	if err := skipping.Install(scriptPolicy(dynamicLookup), nil); err != nil {
		t.Fatalf("ordinary disabled condition was compiled: %v", err)
	}
	plain, err := skipping.Evaluate(functionRequest())
	if err != nil || !plain.IsAllowed || plain.Reason != "" {
		t.Fatalf("ordinary disabled condition changed: %+v %v", plain, err)
	}
	if err := store.Install(scriptPolicy("function current(){return this}; current()[String(ctx.getRequestData())]; true"), nil); err != nil {
		t.Fatal(err)
	}
	req := functionRequest()
	req.RequestData = "eval"
	got, err := store.Evaluate(req)
	if err == nil || got.IsAllowed || !strings.Contains(err.Error(), "global JavaScript receiver is unsupported") {
		t.Fatalf("global receiver boundary: %+v %v", got, err)
	}
}

func TestDisabledEvalDynamicSelectorIsConservative(t *testing.T) {
	for _, excluded := range []bool{false, true} {
		t.Run(map[bool]string{false: "included", true: "excluded"}[excluded], func(t *testing.T) {
			def := evalGateDefinition()
			def.Resources = append(def.Resources, model.ResourceDef{Name: "table", Parent: "database", IsValidLeaf: evalGateBool(true), MatcherOptions: model.StringOptions{"wildCard": "false"}})
			p := evalGatePolicy()
			p.PolicyItems[0].Conditions = nil
			p.Resources["table"] = model.PolicyResource{Values: []string{"prefix_${{eval('value')}}_suffix"}, IsExcludes: excluded}
			grant := evalGateGrant()
			grant.Resources["table"] = model.PolicyResource{Values: []string{"any"}}
			store, _ := New("gpdb_dev")
			if err := store.Install(evalGateBytes(t, def, 1, p, grant), nil); err != nil {
				t.Fatal(err)
			}
			r := evalGateRequest()
			r.Resource.Elements["table"] = "any"
			got, err := store.Evaluate(r)
			assertEvalGate(t, got, err, true)
			r.Resource.Elements["database"] = "other"
			got, err = store.Evaluate(r)
			assertEvalGate(t, got, err, false)
		})
	}
}

func TestDisabledEvalSubjectsAndImpliedAccess(t *testing.T) {
	for _, subject := range []string{"group", "role", "owner"} {
		t.Run(subject, func(t *testing.T) {
			p, r := evalGatePolicy(), evalGateRequest()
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
			if err := store.Install(evalGateBytes(t, evalGateDefinition(), 1, p, evalGateGrant()), roles); err != nil {
				t.Fatal(err)
			}
			got, err := store.Evaluate(r)
			assertEvalGate(t, got, err, true)
			r.User = "bob"
			r.UserGroups = nil
			got, err = store.Evaluate(r)
			assertEvalGate(t, got, err, false)
		})
	}
	def := evalGateDefinition()
	def.AccessTypes[0].ImpliedGrants = []string{"insert"}
	p := evalGatePolicy()
	p.AdditionalResources = []map[string]model.PolicyResource{{"database": {Values: []string{"archive"}}}}
	store, _ := New("gpdb_dev")
	if err := store.Install(evalGateBytes(t, def, 1, p, evalGateGrant()), nil); err != nil {
		t.Fatal(err)
	}
	r := evalGateRequest()
	r.Resource.Elements["database"] = "archive"
	r.AccessType = "insert"
	got, err := store.Evaluate(r)
	assertEvalGate(t, got, err, true)
	r.AccessType = "_any"
	got, err = store.Evaluate(r)
	assertEvalGate(t, got, err, true)
	// A resource with expression replacement disabled remains a literal.
	def.Resources[0].MatcherOptions = model.StringOptions{"replaceReqExpressions": "false"}
	p = evalGatePolicy()
	p.PolicyItems[0].Conditions = nil
	p.Resources["database"] = model.PolicyResource{Values: []string{"${{eval('true')}}"}}
	store, _ = New("gpdb_dev")
	if err := store.Install(evalGateBytes(t, def, 1, p, evalGateGrant()), nil); err != nil {
		t.Fatal(err)
	}
	got, err = store.Evaluate(evalGateRequest())
	assertEvalGate(t, got, err, false)
}

func TestDisabledEvalTypedBlocksAccessAndOtherTypedEntryPoints(t *testing.T) {
	for _, kind := range []int{model.DataMask, model.RowFilter} {
		for _, template := range []bool{false, true} {
			t.Run(map[int]string{model.DataMask: "mask", model.RowFilter: "filter"}[kind]+map[bool]string{false: "/condition", true: "/template"}[template], func(t *testing.T) {
				p := evalGatePolicy()
				p.PolicyType = kind
				p.PolicyItems = nil
				item := model.TransformItem{PolicyItem: evalGateItem("alice", "select", "eval('true')")}
				if template {
					item.Conditions = nil
				}
				text := "plain SQL eval(column)"
				if template {
					text = "${{eval('true')}}"
				}
				if kind == model.DataMask {
					mask := "CUSTOM"
					item.DataMaskInfo = &model.DataMaskInfo{DataMaskType: &mask, ValueExpr: &text}
					p.DataMaskPolicyItems = []model.TransformItem{item}
				} else {
					item.RowFilterInfo = &model.RowFilterInfo{FilterExpr: &text}
					p.RowFilterPolicyItems = []model.TransformItem{item}
				}
				store, _ := NewWithOptions("gpdb_dev", Options{DisableCustomConditions: true})
				if err := store.Install(evalGateBytes(t, evalGateDefinition(), 1, p, evalGateGrant()), nil); err != nil {
					t.Fatal(err)
				}
				r := evalGateRequest()
				got, err := store.Evaluate(r)
				assertEvalGate(t, got, err, true)
				for _, target := range []int{model.DataMask, model.RowFilter} {
					got, err := store.EvaluateTransform(r, target)
					assertEvalGate(t, got.AccessResult, err, true)
				}
				r.User = "bob"
				got, err = store.Evaluate(r)
				assertEvalGate(t, got, err, false)
			})
		}
	}
	// SQL functions have no relationship to JavaScript eval.
	p := evalGatePolicy()
	p.PolicyType = model.RowFilter
	p.PolicyItems = nil
	text := "eval(column) > 0"
	p.RowFilterPolicyItems = []model.TransformItem{{PolicyItem: evalGateItem("alice", "select", "true"), RowFilterInfo: &model.RowFilterInfo{FilterExpr: &text}}}
	store, _ := New("gpdb_dev")
	if err := store.Install(evalGateBytes(t, evalGateDefinition(), 1, p, evalGateGrant()), nil); err != nil {
		t.Fatal(err)
	}
	got, err := store.Evaluate(evalGateRequest())
	assertEvalGate(t, got, err, false)
	typed, err := store.EvaluateTransform(evalGateRequest(), model.RowFilter)
	if err != nil || !typed.IsAllowed || typed.FilterExpr == nil || *typed.FilterExpr != text || typed.Reason != "" {
		t.Fatalf("ordinary SQL changed: %+v %v", typed, err)
	}
}

func TestDisabledEvalDeltaAndCache(t *testing.T) {
	options := Options{CacheFile: filepath.Join(t.TempDir(), "snapshot.json")}
	store, _ := NewWithOptions("gpdb_dev", options)
	p := evalGatePolicy()
	p.PolicyItems[0].Conditions = nil
	if err := store.Install(evalGateBytes(t, evalGateDefinition(), 1, p, evalGateGrant()), nil); err != nil {
		t.Fatal(err)
	}
	held := store.View()
	p = evalGatePolicy()
	policyJSON, _ := json.Marshal(p)
	var deltaPolicy map[string]any
	if err := json.Unmarshal(policyJSON, &deltaPolicy); err != nil {
		t.Fatal(err)
	}
	deltaPolicy["serviceType"] = "greenplum"
	delta, err := json.Marshal(map[string]any{"serviceName": "gpdb_dev", "serviceDef": evalGateDefinition(), "policyVersion": 2, "policyDeltas": []any{map[string]any{"changeType": 1, "policy": deltaPolicy}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InstallUpdate(store.View(), Documents{Policies: delta}); err != nil {
		t.Fatal(err)
	}
	got, err := store.Evaluate(evalGateRequest())
	assertEvalGate(t, got, err, true)
	got, err = held.Evaluate(evalGateRequest())
	assertEvalGate(t, got, err, false)
	restored, _ := NewWithOptions("gpdb_dev", options)
	if err := restored.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	got, err = restored.Evaluate(evalGateRequest())
	assertEvalGate(t, got, err, true)
	// A changed evaluator must drop the restriction when eval disappears.
	p.PolicyItems[0].Conditions = nil
	delta = []byte(strings.Replace(string(delta), `eval('true')`, `true`, 1))
	var update map[string]any
	if err := json.Unmarshal(delta, &update); err != nil {
		t.Fatal(err)
	}
	update["policyVersion"] = 3
	delta, _ = json.Marshal(update)
	if err := store.InstallUpdate(store.View(), Documents{Policies: delta}); err != nil {
		t.Fatal(err)
	}
	got, err = store.Evaluate(evalGateRequest())
	assertEvalGate(t, got, err, false)
}
