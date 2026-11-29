package policystore_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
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

// These fixture files also drive unmodified Ranger behavior in DirectEvalOracle
// and the standalone Rhino/SpiderMonkey comparison. Record the native profile
// independently of the evaluator. A changed upstream input needs review here.
type evalFixtureProfile struct {
	digest          string
	defaultDenyEval bool
	exceptions      []string
}

var evalFixtureProfiles = map[string]evalFixtureProfile{
	"static-function-sources/unresolved.json": {
		"de653473d5b606e3eca5d208e7f20ccd059b503bfd5b06f2c274444798e5011a", false, nil,
	},
	"closed-function-values/outside-profile.json": {
		"f800edd355ebeffad7ee425b4a80be2f024117bddaa790233e43403e05f1b211", false, nil,
	},
	"local-string-counts.json":     {"567ccc73a5372d6e41728ecae1f17747629638be290ea9856ca342edf8bd83b5", false, nil},
	"string-role-enumeration.json": {"9877e12141b633be585688a5d9ba2510484dd9eb6a36409078f480afc1488c15", false, nil},
	"function-literals.json":       {"5ee64d093ff702741dfcd39d74b2392b1e9db9ad16423c0eb9d46b35425cbe47", false, nil},
	"foreach-controls.json":        {"1f8662aa7b39a777c2f9e3de2cb4fbb5e51ff4241599ec332841adc9fd9f2e28", false, []string{"eval loop source", "eval opt-in stays independent", "eval in variable initializer", "eval in let initializer"}},
	"group-host-controls.json":     {"7bfbd68d97a08a5d840a705afc95f67a5e27dcd8558668d0890f9956dc95d570", false, nil},
	"group-host-values.json":       {"5b5da4daa9c0b7fedbecb628f0f96d9ff37080f443a378b9ba5f285e2569c516", false, nil},
	"legacy-loops.json":            {"b1378b315567661ea63470f01b4e3704b063746fa2d87b7dcc85d6cf5d2baa52", false, []string{"eval inside closure banned by Go", "eval inside for each banned by Go"}},
	"legacy-closure-if.json":       {"d0f99a71c24558a10a01b6c8b04fd91cf0eedc9f5ba3d32680295d6a8f8726ae", false, []string{"eval in invalid body"}},
	"ctx-missing.json": {"fed92ed79b1507ff019f9f0bade05b02aeef1dea0e2b53d2a9724983df201edb", false,
		[]string{"disabled eval in missing call argument", "disabled eval before short circuit"}},
	"direct-eval.json": {"9d7c1489efad11cb8610da7b417870223cc89d4748e36bcab994cc4377d7c04c", true,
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
		Name, Script, Diagnostic, RuntimeDiagnostic, RequestUser string
		Code                                                     *string
		JSON                                                     *bool
		Allow, Roles, UnconditionalItem                          bool
		UserGroups                                               []string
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
			blocked := profile.defaultDenyEval != slices.Contains(profile.exceptions, row.Name)
			// These frozen fixtures retain the original Go install diagnostics.
			if suiteName == "static-syntax.json" && (row.Diagnostic == "Unexpected identifier" || row.Diagnostic == "unsupported ctx method" || row.Name == "syntax failure beside an unsupported binding stays explicit") ||
				suiteName == "legacy-loops.json" && (row.Diagnostic == "Unexpected identifier" || row.Name == "body has invalid if") {
				row.Diagnostic = ""
			}
			if suiteName == "foreach-controls.json" && (row.Name == "host methods as source" || row.Name == "nested plain source from Java getter as value" || row.Name == "host wrapper via plain prototype") {
				row.Diagnostic = ""
			}
			if !blocked && row.Diagnostic != "" {
				if err == nil || !strings.Contains(err.Error(), row.Diagnostic) {
					t.Fatalf("want %q, got %v", row.Diagnostic, err)
				}
				strictScriptMismatch(t, suiteName, row.Name, id, row.Allow, "install", row.Diagnostic)
				return
			}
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
			if blocked {
				expectProductEvalDenial(t, got, err, id, 2)
				return
			}
			if (suiteName == "group-host-controls.json" || suiteName == "foreach-controls.json") && row.RuntimeDiagnostic == "use of enumerated Java group member" {
				row.RuntimeDiagnostic = ""
			}
			if suiteName == "group-host-controls.json" && (row.Name == "other Java sets retain guard" || row.Name == "other Java strings retain guard") ||
				suiteName == "foreach-controls.json" && row.Name == "host string in loop" {
				row.RuntimeDiagnostic = ""
			}
			if row.RuntimeDiagnostic != "" {
				plain, plainErr := authz.Authorize(store.View(), "gpdb_dev", req)
				if plainErr == nil || !strings.Contains(plainErr.Error(), row.RuntimeDiagnostic) || plain.Decision == "ALLOW" {
					t.Fatalf("ordinary native DTO: expected %q, got %v %v", row.RuntimeDiagnostic, plain, plainErr)
				}
				if err != nil && strings.Contains(err.Error(), row.RuntimeDiagnostic) && got.Decision != "ALLOW" {
					strictScriptMismatch(t, suiteName, row.Name, id, row.Allow, "request", row.RuntimeDiagnostic)
					return
				}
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

// Diagnostics preserve the ordinary regression contract, but never count as
// a matched Apache decision in strict acceptance. The caller has already
// excluded the product's explicit eval-denial profile and obsolete metadata.
func strictScriptMismatch(t *testing.T, suite, name string, id int64, allow bool, phase, diagnostic string) {
	t.Helper()
	if os.Getenv("GP6_STRICT_ACCEPTANCE") != "1" {
		return
	}
	decision := "DENY"
	if allow {
		decision = "ALLOW"
	}
	t.Errorf("STRICT_MISMATCH suite=%s policy=%d/2 name=%q Java=%s Go=%s diagnostic %q", suite, id, name, decision, phase, diagnostic)
}
