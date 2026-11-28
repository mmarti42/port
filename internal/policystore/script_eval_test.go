package policystore_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestGreenplumForEachControls(t *testing.T)       { checkEvalPolicies(t, "foreach-controls.json") }
func TestGreenplumLegacySyntax(t *testing.T)          { checkEvalPolicies(t, "legacy-loops.json") }
func TestGreenplumLiteralEval(t *testing.T)           { checkEvalPolicies(t, "direct-eval.json") }
func TestGreenplumRuntimeEval(t *testing.T)           { checkEvalPolicies(t, "runtime-eval.json") }
func TestGreenplumEvalArguments(t *testing.T)         { checkEvalPolicies(t, "eval-arguments.json") }
func TestGreenplumStaticConditionSyntax(t *testing.T) { checkEvalPolicies(t, "static-syntax.json") }
func TestGreenplumEvalDeclarations(t *testing.T)      { checkEvalPolicies(t, "eval-declarations.json") }
func TestGreenplumGlobalScriptBindings(t *testing.T)  { checkEvalPolicies(t, "jsr223-policies.json") }

// These fixture files also drive unmodified Ranger behavior in DirectEvalOracle
// and the standalone Rhino/SpiderMonkey comparison. Record the native profile
// independently of the evaluator. A changed upstream input needs review here.
type evalFixtureProfile struct {
	digest          string
	defaultDenyEval bool
	exceptions      []string
}

var evalFixtureProfiles = map[string]evalFixtureProfile{
	"foreach-controls.json": {"f44a4a540591dc0f6321075ca218b63d4df627808529a77b68e97f5211c9cef8", false, []string{"eval loop source", "eval opt-in stays independent", "eval in variable initializer", "eval in let initializer"}},
	"legacy-loops.json":     {"b1378b315567661ea63470f01b4e3704b063746fa2d87b7dcc85d6cf5d2baa52", false, []string{"eval inside closure banned by Go", "eval inside for each banned by Go"}},
	"direct-eval.json": {"02d10c3860c78c1db09c338d68a86d44bff565a2ad51d80edfad93745243fe1d", true,
		[]string{"Function constructor", "Function does not capture locals", "local shadow eval function"}},
	"eval-arguments.json":    {"1df86a827852f414471677c2305dfad4171e1f97afcd2e39b4f8c8bba5ab0f84", true, nil},
	"eval-declarations.json": {"fcfedf4d652b9d903f36f165666a4e721ce0c8a0265d6771591d755a55741dcc", true, nil},
	"runtime-eval.json":      {"babb9dd77a87e9e6c62c6f19b34c23a11043d8000837ed6fbf6f1118b9beafa4", true, nil},
	"static-syntax.json": {"a2e5f86c04918dc77431f61fd5cb32219abc005bf62aa213c67ef1f22301ff45", false,
		[]string{"malformed expr inside literal eval is a different parse boundary"}},
	"jsr223-policies.json": {"423275f44005c40e1fdcbe7e2c874397a67460b3b0abf8fce1cb7b2a0a618216", false,
		[]string{"conditional permission with var and direct eval", "local direct eval with var"}},
}

func expectProductEvalDenial(t *testing.T, result authz.Result, err error, id, version int64) {
	t.Helper()
	const reason = "JavaScript eval is disabled"
	access := result.Permissions["select"].Access
	if err != nil || result.Decision != "DENY" || result.Reason != reason || access.Decision != "DENY" ||
		access.Reason != reason || access.Policy.ID != id || access.Policy.Version == nil || *access.Policy.Version != version {
		t.Fatalf("want DENY with %q from %d/%d, got %+v, %v", reason, id, version, result, err)
	}
}

func checkEvalPolicies(t *testing.T, suiteName string) {
	var cases []struct {
		Name, Script, Code, Diagnostic, RuntimeDiagnostic string
		JSON                                              *bool
		Allow, Roles                                      bool
	}
	suite, err := os.ReadFile("../../testdata/greenplum/requestscripts/" + suiteName)
	if err != nil {
		t.Fatal(err)
	}
	profile := evalFixtureProfiles[suiteName]
	if fmt.Sprintf("%x", sha256.Sum256(bytes.ReplaceAll(suite, []byte("\r\n"), []byte("\n")))) != profile.digest {
		t.Fatalf("%s changed: review which scenarios exercise the native eval restriction", suiteName)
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
			blocked := profile.defaultDenyEval != slices.Contains(profile.exceptions, row.Name)
			// These frozen fixtures retain the old install diagnostic for the two Rhino extensions.
			if suiteName == "static-syntax.json" && (row.Name == "Rhino legacy expression closure" || row.Name == "Rhino for each") || suiteName == "legacy-loops.json" && row.Diagnostic == "Unexpected identifier" {
				row.Diagnostic = ""
			}
			if !blocked && row.Diagnostic != "" {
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
			if blocked {
				expectProductEvalDenial(t, got, err, id, 2)
				return
			}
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
			if got.Decision != want || got.Reason != "" || got.Permissions["select"].Access.Reason != "" || policy.ID != id || row.Allow && (policy.Version == nil || *policy.Version != 2) || !row.Allow && policy.Version != nil {
				t.Fatalf("want %s policy %d, got %+v", want, id, got)
			}
		})
	}
}
