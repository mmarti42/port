package policystore

import (
	"encoding/json"
	"os"
	"testing"
)

func TestGreenplumScriptPrograms(t *testing.T) {
	var programs []struct {
		Method, Script string
		Expected       bool
	}
	read := func(name string, dst any) {
		t.Helper()
		data, err := os.ReadFile("../../testdata/greenplum/requestscripts/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, dst); err != nil {
			t.Fatal(err)
		}
	}
	read("programs", &programs)
	profileJSON, err := os.ReadFile("../../testdata/apache/requestscripts/profiles.json")
	if err != nil {
		t.Fatal(err)
	}
	var profile struct{ UserStore json.RawMessage }
	if err := json.Unmarshal(profileJSON, &profile); err != nil {
		t.Fatal(err)
	}
	for _, row := range programs {
		t.Run(row.Method, func(t *testing.T) {
			store, err := NewWithOptions("gpdb_dev", Options{EnableImplicitUserStoreEnricher: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.InstallDocuments(Documents{Policies: scriptPolicy(row.Script), Roles: roleDoc(1, "outer"), UserStore: profile.UserStore}); err != nil {
				t.Fatal(err)
			}
			req := functionRequest()
			req.User = "test-user"
			req.UserGroups = []string{"test-group1", "test-group2"}
			for range 2 {
				expectDecision(t, store, req, row.Expected)
			}
		})
	}
	var templates []struct{ Method, Template string }
	read("templates", &templates)
	for _, row := range templates {
		t.Run(row.Method, func(t *testing.T) {
			if err := validateRequestExpressions(row.Template, true); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestExtensionDiagnostics(t *testing.T) {
	store, err := New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	// Java exposes this method. An access decision must never treat it as
	// absent merely because the Go runtime lacks the implementation.
	if err := store.Install(scriptPolicy("var key='to'+'Source'; typeof [1,2][key]==='undefined'"), nil); err != nil {
		t.Fatal(err)
	}
	got, err := store.Evaluate(functionRequest())
	if err == nil || got.IsAllowed {
		t.Fatalf("expected diagnostic, got %+v, %v", got, err)
	}
	for _, source := range []string{
		"if (false) { var module = java.time.LocalDate; } true",
		"function unused() { return ctx.logInfo('unused'); } true",
		"var [head,...rest]=[1,2]; true",
		"var [n=3]=[]; n===3",
		"var {x,...more}={x:1,y:2}; true",
	} {
		if err := store.Install(scriptPolicy(source), nil); err == nil {
			t.Errorf("published unsupported %s", source)
		}
	}
}
