package policystore

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func scriptPolicy(script string) []byte {
	encoded, _ := json.Marshal(script)
	policy := string(rolePolicy(1, "outer"))
	policy = strings.Replace(policy, `"name":"greenplum"`, `"name":"greenplum","policyConditions":[
		{"name":"expression","evaluator":"org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}]`, 1)
	policy = strings.Replace(policy, `"roles":["outer"]`, `"groups":["public"],"conditions":[{"type":"expression","values":[`+string(encoded)+`]}]`, 1)
	return []byte(policy)
}

func expectPolicyScriptDenied(t *testing.T, store *Store, req model.AccessRequest, id int64, version *int64) {
	t.Helper()
	got, err := store.Evaluate(req)
	if err != nil || got.IsAllowed || !got.IsAccessDetermined || got.Reason != "JavaScript execution is disabled" || got.PolicyID != id ||
		(version == nil) != (got.PolicyVersion == nil) || version != nil && *got.PolicyVersion != *version {
		t.Fatalf("expected JavaScript denial from policy %d, got %+v, %v", id, got, err)
	}
}

func TestPolicyScriptsAreInert(t *testing.T) {
	data, err := os.ReadFile("../../testdata/apache/requestscripts/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Script string }
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	sources := []string{
		"IS_IN_ROLE('outer') && IS_IN_ROLE('leaf')",
		"ctx.isInRole('outer') && !ctx.isInRole('leaf')",
		"IS_IN_GROUP('lab_group')",
		"ctx.getUser() === 'lab_member'",
		"ctx.getUser().equals('lab_member') && ctx.getUser() instanceof String",
		"typeof ctx.getUser() === 'object' && ctx.getUser().length() === 10",
		"ctx.setResult(true); REQ.clientType.length;",
		"try { throw 'skip'; } catch (e) { ctx.setResult(true); } finally { var ignored = 1; }",
		"ctx.setResult(true); throw 'finished';",
		"ctx.result = true; ctx.result;",
		"var first=ctx.getUser(); var second=ctx.getUser(); ctx.result = first != null && second != null && (first == second);",
		"var passed=false; function assign(v){try { ctx.result=v; } catch(e) { passed=true; }} assign(3); passed;",
		"(function(n){return Math.max(1, n) === 3;})(3);",
		"var sum = 0; [1,2,3].forEach(function(n){sum+=n;}); Number.isInteger(sum) && sum === 6",
		"ctx.isInGroup('absent') || ctx.getUser() == 'lab_member'",
		"ctx.setResult(ctx.isInGroup('lab_group')); ctx.getResult()",
		"!IS_IN_GROUP('lab_group') === false",
		"IS_IN_GROUP('HAS_TAG')",
		"IS_IN_GROUP('[[lab]]')",
		"IS_IN_ANY_GROUP && HAS_NO_TAG",
		"UGNAMES.intersects(['lab_group']) && GET_UG_NAMES(null,'|') == 'lab_group'",
		"test",
		"typeof OrdinaryName === 'undefined'",
		"try { ordinaryName } catch (e) { e.name === 'ReferenceError' }",
		`try { missingCall() } catch (e) { e.message === '"missingCall" is not defined.' }`,
		"ctx.setResult(true); ordinaryName",
		"ctx.setResult(true); try { ordinaryName } catch(e) { false }",
		"missingCall(ctx.setResult(true))",
		"if (false) { missingRangerBinding(); } true",
		"ctx.setResult(true); throw new ReferenceError('intentional')",
		"ctx.setResult(true); throw {name:'ReferenceError',message:'Packages is not defined'}",
		"function local(){return true}local.call(ctx.getUserGroups())",
		"typeof GET_TAG_ATTR === 'undefined'",
		"true || typeof GET_USER_ATTR === 'undefined'",
		"globalThis.IS_IN_GROUP('lab_group')",
		"this.IS_IN_GROUP('lab_group')",
		"ctx['isInGroup']('lab_group')",
		"ctx.getUser.constructor('return true')()",
		"(0,IS_IN_GROUP)('lab_group')",
		"String(ctx.hashCode())",
		`IS_IN_GR\u004fUP('lab_group')`,
		"ctx.getUser() === ctx.getResourceZone()",
		"ctx.setResult('yes')",
		"if (false) { importPackage(java); } true",
		"function unused() { return ctx.hashCode(); } true",
		"try { ctx.getClass() } catch(e) { true }",
		"eval(String(ctx.unavailable()))",
	}
	for _, c := range cases {
		sources = append(sources, c.Script)
	}
	version := int64(1)
	for _, source := range sources {
		t.Run(source, func(t *testing.T) {
			store, err := New("gpdb_dev")
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Install(scriptPolicy(source), roleDoc(1, "outer")); err != nil {
				t.Fatal(err)
			}
			expectPolicyScriptDenied(t, store, functionRequest(), 11, &version)
		})
	}
}
