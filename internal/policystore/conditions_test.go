package policystore

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPublishableApacheRequestScripts(t *testing.T) {
	data, err := os.ReadFile("../../testdata/apache/requestscripts/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Script   string
		Expected any
	}
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		_, condition := tc.Expected.(bool)
		t.Run(tc.Script, func(t *testing.T) {
			if err := validateProgram(tc.Script, true, condition); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func scriptPolicy(script string) []byte {
	encoded, _ := json.Marshal(script)
	policy := string(rolePolicy(1, "outer"))
	policy = strings.Replace(policy, `"name":"greenplum"`, `"name":"greenplum","policyConditions":[
		{"name":"expression","evaluator":"org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}]`, 1)
	policy = strings.Replace(policy, `"roles":["outer"]`, `"groups":["public"],"conditions":[{"type":"expression","values":[`+string(encoded)+`]}]`, 1)
	return []byte(policy)
}

func TestTrustedScriptBindings(t *testing.T) {
	for _, tc := range []struct {
		script  string
		roles   []byte
		allowed bool
	}{
		{"IS_IN_ROLE('outer') && IS_IN_ROLE('leaf')", roleDoc(1, "outer"), true},
		{"ctx.isInRole('outer') && !ctx.isInRole('leaf')", roleDoc(1, "outer"), false},
		{"IS_IN_GROUP('lab_group')", nil, true},
		{"ctx.isInGroup('absent') || ctx.getUser() == 'lab_member'", nil, true},
		{"ctx.setResult(ctx.isInGroup('lab_group')); ctx.getResult()", nil, true},
		{"!IS_IN_GROUP('lab_group') === false", nil, true},
		{"IS_IN_GROUP('HAS_TAG')", nil, false},
		{"IS_IN_GROUP('[[lab]]')", nil, false},
		{"IS_IN_ANY_GROUP && HAS_NO_TAG", nil, true},
		{"UGNAMES.intersects(['lab_group']) && GET_UG_NAMES(null,'|') == 'lab_group'", nil, true},
	} {
		t.Run(tc.script, func(t *testing.T) {
			store, _ := New("gpdb_dev")
			if err := store.Install(scriptPolicy(tc.script), tc.roles); err != nil {
				t.Fatal(err)
			}
			expectDecision(t, store, functionRequest(), tc.allowed)
		})
	}
}

func TestRejectUnimplementedScriptBeforePublication(t *testing.T) {
	store, _ := New("gpdb_dev")
	if err := store.Install(scriptPolicy("false"), nil); err != nil {
		t.Fatal(err)
	}
	for _, script := range []string{
		"typeof GET_TAG_ATTR === 'undefined'",
		"true || typeof GET_USER_ATTR === 'undefined'",
		"globalThis.IS_IN_GROUP('lab_group')",
		"this.IS_IN_GROUP('lab_group')",
		"ctx['isInGroup']('lab_group')",
		"ctx.getUser.constructor('return true')()",
		"(0,IS_IN_GROUP)('lab_group')",
		"eval('true')",
		"ctx.isInAnyRole()",
		`IS_IN_GR\u004fUP('lab_group')`,
		"IS_IN_ROLE('leaf')",
		"ctx.getUser() === 'lab_member'",
		"ctx.setResult('yes')",
		"if (false) { missingRangerBinding(); } true",
		"function unused() { return ctx.unimplemented(); } true",
		"var group = URNAMES; true",
		"try { ctx.getTag() } catch(e) { true }",
	} {
		t.Run(script, func(t *testing.T) {
			err := store.Install(scriptPolicy(script), nil)
			if err == nil || !strings.Contains(err.Error(), `condition "expression"`) {
				t.Fatalf("expected named condition error, got %v", err)
			}
			expectDecision(t, store, functionRequest(), false)
		})
	}
}
