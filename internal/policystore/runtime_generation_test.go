package policystore_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestRuntimeEvalGeneration(t *testing.T) {
	checkEvalGeneration(t, "runtime-lifecycle.json", 25)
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
			var allow bool
			if err := json.Unmarshal(row[0], &source); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(row[1], &allow); err != nil {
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
			if len(row) > 2 && row[2][0] == '"' {
				var reason string
				if err := json.Unmarshal(row[2], &reason); err != nil {
					t.Fatal(err)
				}
				if err == nil || !strings.Contains(err.Error(), reason) || res.Decision == "ALLOW" {
					t.Fatalf("v%d %s wanted diagnostic, got %+v %v", s.Version, source, res, err)
				}
				continue
			}
			want, id := "DENY", int64(-1)
			if allow {
				want, id = "ALLOW", 3100+s.Version
			}
			if err != nil {
				t.Fatalf("v%d %s: %v", s.Version, source, err)
			}
			info := res.Permissions["select"].Access.Policy
			if res.Decision != want || info.ID != id || allow && (info.Version == nil || *info.Version != s.Version) || !allow && info.Version != nil {
				t.Fatalf("v%d %s wanted %s/%d, got %+v %v", s.Version, source, want, id, res, err)
			}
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
	// A bad static binding still aborts publication. A bad dynamic binding in
	// one request is a request error and does not invalidate the current snapshot.
	invalid := stage{Version: 4, Script: "unknownPolicyBinding()"}
	if err := s.Install(policy(invalid), nil); err == nil {
		t.Fatal("invalid outer policy published")
	}
	check(s.View(), stages[len(stages)-1])
}
