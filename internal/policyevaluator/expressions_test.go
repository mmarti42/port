package policyevaluator

import (
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestExpressionBindingsAndReplacement(t *testing.T) {
	r := model.AccessRequest{User: "sam", UserGroups: []string{"z", "a", "z"}, UserRoles: []string{"sales"}, UserStore: &model.RangerUserStore{
		UserAttrMapping:  map[string]map[string]string{"sam": {"dept": "r&d", "dollar": "$1", "escape": "a\\b"}},
		GroupAttrMapping: map[string]map[string]string{"z": {"area": "east"}, "a": {"area": "west"}},
	}}
	for _, test := range []struct{ input, want string }{
		{"${{USER._name}}/${{USER.dept}}/${{USER.missing}}", "sam/r&d/undefined"},
		{"${{USER.dollar}}:${{USER.escape}}", "USER.dollar:ab"},
		{"${{UG.a.area}}:${{UGA.sVal.area}}:${{UGA.mVal.area.join('|')}}", "west:west:west|east"},
		{"${{UGNAMES.join(',')}}/${{URNAMES.includes('sales')}}/${{HAS_UG_ATTR('area') && ctx.hasUserAttr('dept')}}", "a,z/true/true"},
		{"before ${{\nUSER._name}} after {col}", "before ${{\nUSER._name}} after {col}"},
	} {
		expr, err := compileLegacyTemplate(test.input)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := expr.resolve(r)
		if err != nil || actual != test.want {
			t.Errorf("%q: got %q, %v; want %q", test.input, actual, err, test.want)
		}
	}
}

func TestResourceSubstitutionPreservesMatcherClass(t *testing.T) {
	r := model.AccessRequest{User: "sam", UserStore: &model.RangerUserStore{UserAttrMapping: map[string]map[string]string{"sam": {"dept": "*", "name": "x_{USER}"}}}}
	def := resourceDef{wildcard: true, replaceTokens: true, replaceExpressions: true}
	for _, test := range []struct {
		policy, resource string
		want             bool
	}{
		{"${{USER.dept}}", "anything", false}, {"${{USER.dept}}", "*", true},
		{"${{USER.dept}}*", "anything", false}, {"${{USER.dept}}*", "*foo", true},
		{"${{USER.name}}", "x_sam", true}, {"\\{USER}", "{USER}", true},
		{"{unknown}", "{unknown}", true},
	} {
		p, err := newResourcePattern(test.policy, def, false)
		if expressionPattern.MatchString(test.policy) {
			if err != ErrJavaScriptDisabled {
				t.Fatalf("resource %q: %v", test.policy, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		actual, err := p.matches(test.resource, r)
		if err != nil || actual != test.want {
			t.Errorf("%q against %q: %v, %v", test.policy, test.resource, actual, err)
		}
	}
}

func TestExpandedResourceTemplateWithGapOrUnknownKey(t *testing.T) {
	schema,err:=NewServiceSchema(model.ServiceDef{Resources:[]model.ResourceDef{{Name:"database"},{Name:"table",Parent:"database"}}, AccessTypes:[]model.AccessTypeDef{{Name:"select"}}})
	if err!=nil{t.Fatal(err)}
	policy,err:=Compile(model.Policy{Resources:map[string]model.PolicyResource{"database":{Values:[]string{"*"}},"table":{Values:[]string{"orders"}}}},schema)
	if err!=nil{t.Fatal(err)}
	for _,fields:=range []map[string]string{{"table":"orders"},{"table.database":"orders"},{"database":"warehouse","extra":"x"}}{
		req:=model.AccessRequest{Resource:model.AccessResource{Elements:fields},AccessType:"select"}
		if err=schema.ValidateRequest(req);err==nil{t.Fatalf("offline validation accepted %+v",fields)}
		req.FromResourceTemplate=true
		if err=schema.ValidateRequest(req);err!=nil{t.Fatal(err)}
		got,err:=policy.Applies(req)
		if err!=nil || got!=None{t.Fatalf("%v: match %d, %v",fields,got,err)}
	}
}

func TestACLDynamicCandidatePersistsAcrossAdditionalResources(t *testing.T) {
	schema, err := NewServiceSchema(model.ServiceDef{Resources: []model.ResourceDef{{Name: "table", MatcherOptions: model.StringOptions{"wildCard": "false"}}}})
	if err != nil {
		t.Fatal(err)
	}
	set := func(name string) map[string]model.PolicyResource {
		return map[string]model.PolicyResource{"table": {Values: []string{name}}}
	}
	p, err := Compile(model.Policy{Resources: set("{USER}_log"), AdditionalResources: []map[string]model.PolicyResource{set("other_log")}}, schema)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		table                string
		matched, conditional bool
	}{{"sam_log", true, false}, {"other_log", true, true}, {"different", false, false}} {
		r := model.AccessRequest{User: "sam", Resource: model.AccessResource{Elements: map[string]string{"table": tc.table}}}
		m, c, err := p.ACLResourceMatch(r)
		if err != nil || m != tc.matched || c != tc.conditional {
			t.Errorf("%s: %v/%v, %v", tc.table, m, c, err)
		}
	}
}
