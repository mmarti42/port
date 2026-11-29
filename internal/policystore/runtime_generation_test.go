package policystore_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestRuntimeEvalGeneration(t *testing.T) {
	checkEvalGeneration(t, "runtime-lifecycle.json", 25)
}

func TestFiniteFunctionEvalGeneration(t *testing.T) {
	checkEvalGeneration(t, "finite-function-sources/product-eval.json", 6)
}

func TestEvalDeclarationsAcrossTenants(t *testing.T) {
	checkEvalGeneration(t, "declaration-isolation.json", 14)
}

func checkEvalGeneration(t *testing.T, name string, expected int) {
	const base = "../../testdata/greenplum/"
	type stage struct {
		Version int64
		Script  string
		Rows    [][]json.RawMessage
	}
	var stages []stage
	data, err := os.ReadFile(base + "requestscripts/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &stages); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(base + "greenplum_programs.json")
	if err != nil {
		t.Fatal(err)
	}
	policy := func(s stage) []byte {
		var root map[string]any
		if err := json.Unmarshal(original, &root); err != nil {
			t.Fatal(err)
		}
		delete(root, "tests")
		root["policyVersion"] = s.Version
		p := root["policies"].([]any)[0].(map[string]any)
		root["policies"] = []any{p}
		p["name"], p["id"], p["version"] = "runtime", 3100+s.Version, s.Version
		p["resources"].(map[string]any)["database"].(map[string]any)["values"] = []string{"dynamic"}
		p["policyItems"].([]any)[0].(map[string]any)["conditions"].([]any)[0].(map[string]any)["values"] = []string{s.Script}
		encoded, err := json.Marshal(root)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	check := func(v policystore.View, s stage) int {
		for _, row := range s.Rows {
			var source string
			if err := json.Unmarshal(row[0], &source); err != nil {
				t.Fatal(err)
			}
			q := authz.Request{User: &authz.User{Name: "alice"}, Access: &authz.Access{Resource: &authz.Resource{Name: "database:dynamic"}, Permissions: []string{"select"}}, Context: &authz.Context{ServiceName: "gpdb_dev", AdditionalInfo: map[string]any{"code": source}}}
			if len(row) > 2 && row[2][0] == '{' {
				var caller struct {
					User   string
					Groups []string
				}
				if err := json.Unmarshal(row[2], &caller); err != nil {
					t.Fatal(err)
				}
				q.User = &authz.User{Name: caller.User, Groups: caller.Groups}
			}
			res, err := authz.Authorize(v, "gpdb_dev", q)
			// Every tested generation contains a reference to built-in eval.
			// Check the matched generation for each caller and each distinct input.
			expectProductEvalDenial(t, res, err, 3100+s.Version, s.Version)
		}
		return len(s.Rows)
	}
	s, err := policystore.New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	var previous policystore.View
	count := 0
	for i, st := range stages {
		if err := s.Install(policy(st), nil); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			previous = s.View()
		}
		count += check(s.View(), st)
	}
	count += check(previous, stages[0])
	if count != expected {
		t.Fatal(count)
	}
	// An unrelated invalid policy still aborts publication and preserves the
	// previous generation's product-specific denials.
	invalid := stage{Version: 4, Script: "ctx.logWarn('update')"}
	if err := s.Install(policy(invalid), nil); err == nil {
		t.Fatal("invalid outer policy published")
	}
	check(s.View(), stages[len(stages)-1])
}
