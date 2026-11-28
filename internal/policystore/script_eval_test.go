package policystore_test

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestGreenplumLiteralEval(t *testing.T)           { checkEvalPolicies(t, "direct-eval.json") }
func TestGreenplumRuntimeEval(t *testing.T)           { checkEvalPolicies(t, "runtime-eval.json") }
func TestGreenplumEvalArguments(t *testing.T)         { checkEvalPolicies(t, "eval-arguments.json") }
func TestGreenplumStaticConditionSyntax(t *testing.T) { checkEvalPolicies(t, "static-syntax.json") }
func TestGreenplumEvalDeclarations(t *testing.T)      { checkEvalPolicies(t, "eval-declarations.json") }
func TestGreenplumGlobalScriptBindings(t *testing.T)  { checkEvalPolicies(t, "jsr223-policies.json") }

func checkEvalPolicies(t *testing.T, name string) {
	var cases []struct {
		Name, Script, Code, Diagnostic, RuntimeDiagnostic string
		JSON                                              *bool
		Allow, Roles                                      bool
	}
	suite, err := os.ReadFile("../../testdata/greenplum/requestscripts/" + name)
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
			if row.Roles {
				roles, err = os.ReadFile("../../testdata/greenplum/requestscripts/runtime-roles.json")
				if err != nil {
					t.Fatal(err)
				}
			}
			err = store.Install(snapshot, roles)
			if row.Diagnostic != "" {
				if err == nil || !strings.Contains(err.Error(), row.Diagnostic) {
					t.Fatalf("want %q, got %v", row.Diagnostic, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			req := authz.Request{
				User:    &authz.User{Name: "alice", Groups: []string{"staff"}},
				Access:  &authz.Access{Resource: &authz.Resource{Name: "database:" + name}, Action: "alice", Permissions: []string{"select"}},
				Context: &authz.Context{ServiceName: "gpdb_dev", AdditionalInfo: map[string]any{"code": row.Code}},
			}
			got, err := authz.Authorize(store.View(), "gpdb_dev", req)
			if row.RuntimeDiagnostic != "" {
				if err == nil || !strings.Contains(err.Error(), row.RuntimeDiagnostic) || got.Decision == "ALLOW" {
					t.Fatalf("expected %q, got %v %v", row.RuntimeDiagnostic, got, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := "ALLOW"
			if !row.Allow {
				want, id = "DENY", -1
			}
			policy := got.Permissions["select"].Access.Policy
			if got.Decision != want || policy.ID != id || row.Allow && (policy.Version == nil || *policy.Version != 2) || !row.Allow && policy.Version != nil {
				t.Fatalf("want %s policy %d, got %+v", want, id, got)
			}
		})
	}
}
