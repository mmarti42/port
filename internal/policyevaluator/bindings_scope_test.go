package policyevaluator

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

func TestRangerScriptBindings(t *testing.T) {
	input, err := os.ReadFile("../../testdata/greenplum/requestscripts/jsr223-bindings.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, User       string
		Scripts, Results []string
	}
	if err := json.Unmarshal(input, &cases); err != nil {
		t.Fatal(err)
	}
	for _, row := range cases {
		t.Run(row.Name, func(t *testing.T) {
			req := model.AccessRequest{User: row.User}
			state, err := newScriptRuntime(req, false)
			if err != nil {
				t.Fatal(err)
			}
			for i, src := range row.Scripts {
				p, err := compileScript("request-expression", src)
				if err != nil {
					t.Fatalf("compile #%d: %v", i+1, err)
				}
				value, _, err := state.run(p)
				if p.evalDisabled {
					if value != nil || !errors.Is(err, ErrEvalDisabled) {
						t.Fatalf("eval fragment #%d: %v, %v", i+1, value, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("run #%d: %v", i+1, err)
				}
				if got := value.String(); got != row.Results[i] {
					t.Errorf("fragment #%d: Java %q, Go %q", i+1, row.Results[i], got)
				}
			}
		})
	}
}

func TestDefaultGojaBindings(t *testing.T) {
	vm := goja.New()
	value, err := vm.RunString(`var outer; const limit = 2; [typeof outer, limit].join(":")`)
	if err != nil || value.String() != "undefined:2" {
		t.Fatalf("default ECMAScript scope: %v, %v", value, err)
	}
	another := goja.New()
	value, err = another.RunString("typeof limit")
	if err != nil || value.String() != "undefined" {
		t.Fatalf("independent default runtime: %v, %v", value, err)
	}
}
