package policystore_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestGreenplumForEachControls(t *testing.T)     { checkEvalPolicies(t, "foreach-controls.json") }
func TestGreenplumLegacySyntax(t *testing.T)        { checkEvalPolicies(t, "legacy-loops.json") }
func TestGreenplumExpressionClosureIf(t *testing.T) { checkEvalPolicies(t, "legacy-closure-if.json") }
func TestGreenplumMissingCtxMembers(t *testing.T)   { checkEvalPolicies(t, "ctx-missing.json") }
func TestGreenplumGroupHostValues(t *testing.T)     { checkEvalPolicies(t, "group-host-values.json") }
func TestGreenplumLiteralEval(t *testing.T)         { checkEvalPolicies(t, "direct-eval.json") }
func TestGreenplumFunctionLiterals(t *testing.T)    { checkEvalPolicies(t, "function-literals.json") }
func TestGreenplumFunctionValueFrontier(t *testing.T) {
	checkEvalPolicies(t, "closed-function-values/outside-profile.json")
}
func TestGreenplumUnresolvedFunctionSources(t *testing.T) {
	checkEvalPolicies(t, "static-function-sources/unresolved.json")
}
func TestGreenplumRuntimeEval(t *testing.T)           { checkEvalPolicies(t, "runtime-eval.json") }
func TestGreenplumEvalArguments(t *testing.T)         { checkEvalPolicies(t, "eval-arguments.json") }
func TestGreenplumStaticConditionSyntax(t *testing.T) { checkEvalPolicies(t, "static-syntax.json") }
func TestGreenplumEvalDeclarations(t *testing.T)      { checkEvalPolicies(t, "eval-declarations.json") }
func TestGreenplumGlobalScriptBindings(t *testing.T)  { checkEvalPolicies(t, "jsr223-policies.json") }
func TestGreenplumStringRoleEnumeration(t *testing.T) {
	checkEvalPolicies(t, "string-role-enumeration.json")
}
func TestGreenplumLocalStringCounts(t *testing.T) {
	checkEvalPolicies(t, "local-string-counts.json")
}

func expectProductEvalDenial(t *testing.T, result authz.Result, err error, id, version int64) {
	t.Helper()
	const reason = "JavaScript execution is disabled"
	access := result.Permissions["select"].Access
	if err != nil || result.Decision != "DENY" || result.Reason != reason || access.Decision != "DENY" ||
		access.Reason != reason || access.Policy.ID != id || access.Policy.Version == nil || *access.Policy.Version != version {
		t.Fatalf("want DENY with %q from %d/%d, got %+v, %v", reason, id, version, result, err)
	}
}

func checkEvalPolicies(t *testing.T, suiteName string) {
	t.Helper()
	// DirectEvalOracle serializes its tree and uses ObjectMapper.readValue.
	checkScriptPolicies(t, suiteName, func(view policystore.View, service string, req authz.Request) (authz.Result, error) {
		raw, err := json.Marshal(req)
		if err != nil {
			return authz.Result{}, err
		}
		decoded, err := authz.DecodeNativeRequest(raw)
		if err != nil {
			return authz.Result{}, err
		}
		return decoded.Authorize(view, service)
	})
}

func checkScriptPolicies(t *testing.T, suiteName string, authorize func(policystore.View, string, authz.Request) (authz.Result, error)) {
	t.Helper()
	var cases []struct {
		Name, Script, RequestUser string
		Code                      *string
		JSON                      *bool
		Roles, UnconditionalItem  bool
		UserGroups                []string
	}
	suite, err := os.ReadFile("../../testdata/greenplum/requestscripts/" + suiteName)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(suite, &cases); err != nil {
		t.Fatal(err)
	}
	def, err := os.ReadFile("../../testdata/greenplum/greenplum_programs.json")
	if err != nil {
		t.Fatal(err)
	}
	for i, row := range cases {
		t.Run(row.Name, func(t *testing.T) {
			var input map[string]any
			if err := json.Unmarshal(def, &input); err != nil {
				t.Fatal(err)
			}
			delete(input, "tests")
			p := input["policies"].([]any)[0].(map[string]any)
			input["policies"] = []any{p}
			id := int64(2000 + i)
			name := fmt.Sprintf("literal_%d", i)
			p["id"], p["name"] = id, row.Name
			p["resources"].(map[string]any)["database"].(map[string]any)["values"] = []string{name}
			cond := p["policyItems"].([]any)[0].(map[string]any)["conditions"].([]any)[0].(map[string]any)
			cond["values"] = []string{row.Script}
			if row.UnconditionalItem {
				items := p["policyItems"].([]any)
				fallback := maps.Clone(items[0].(map[string]any))
				delete(fallback, "conditions")
				p["policyItems"] = append(items, fallback)
			}
			if row.JSON != nil {
				d := input["serviceDef"].(map[string]any)["policyConditions"].([]any)[0].(map[string]any)
				d["evaluatorOptions"] = map[string]string{"enableJsonCtx": fmt.Sprint(*row.JSON)}
			}
			snapshot, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			store, err := policystore.New("gpdb_dev")
			if err != nil {
				t.Fatal(err)
			}
			var roles []byte
			if row.Roles || suiteName == "string-role-enumeration.json" {
				roles, err = os.ReadFile("../../testdata/greenplum/requestscripts/runtime-roles.json")
				if err != nil {
					t.Fatal(err)
				}
			}
			err = store.Install(snapshot, roles)
			if err != nil {
				t.Fatal(err)
			}
			groups := row.UserGroups
			if groups == nil {
				groups = []string{"staff"}
			}
			user := row.RequestUser
			if user == "" {
				user = "alice"
			}
			req := authz.Request{
				User:    &authz.User{Name: user, Groups: groups},
				Access:  &authz.Access{Resource: &authz.Resource{Name: "database:" + name}, Action: "alice", Permissions: []string{"select"}},
				Context: &authz.Context{ServiceName: "gpdb_dev"},
			}
			if row.Code != nil {
				req.Context.AdditionalInfo = map[string]any{"code": *row.Code}
			}
			got, err := authorize(store.View(), "gpdb_dev", req)
			expectProductEvalDenial(t, got, err, id, 2)
		})
	}
}
