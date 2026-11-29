package policyevaluator

import (
	"testing"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/mmarti42/port/internal/model"
)

func TestMissingMethodDiagnosticIsObjectScoped(t *testing.T) {
	vm := goja.New()
	o := vm.NewObject()
	if err := vm.Set("receiver", o); err != nil {
		t.Fatal(err)
	}
	const source = "try { receiver.absent() } catch (e) { e.message }"
	const standard = "Object has no member 'absent'"
	for _, tc := range []struct {
		selected *goja.Object
		want     string
	}{{nil, standard}, {vm.NewObject(), standard}, {o, "Cannot find function absent."}, {nil, standard}} {
		vm.SetRhinoContextObject(tc.selected)
		got, err := vm.RunString(source)
		if err != nil || got.String() != tc.want {
			t.Fatalf("expected %q, got %v, %v", tc.want, got, err)
		}
	}
}

func TestDefaultGojaEval(t *testing.T) {
	// With the guard unset Goja still executes its normal direct and indirect
	// eval and Function. The host metadata has no effect in this mode.
	vm := goja.New()
	value, err := vm.RunString("function scale(x){eval('x *= 2');return x}; scale(5) + (0,eval)('2') + Function('return 3')()")
	if err != nil || value.ToInteger() != 15 {
		t.Fatalf("default Goja eval: %v, %v", value, err)
	}
	outer, err := parser.ParseFile(nil, "eval-call", "eval('4', 8, 9)", 0, parser.WithDisableSourceMaps)
	if err != nil {
		t.Fatal(err)
	}
	body, err := parser.ParseFile(nil, "<eval>", "7", 0, parser.WithDisableSourceMaps)
	if err != nil {
		t.Fatal(err)
	}
	outer.Body[0].(*ast.ExpressionStatement).Expression.(*ast.CallExpression).CheckedEval = body
	code, err := goja.CompileAST(outer, false)
	if err != nil {
		t.Fatal(err)
	}
	value, err = vm.RunProgram(code)
	if err != nil || value.ToInteger() != 4 {
		t.Fatalf("metadata with guard unset: %v, %v", value, err)
	}
}

func TestMissingReferenceModes(t *testing.T) {
	const source = `(function(){let seen=false; try { noSuchFn(seen=true) } catch(e) { return seen+'|'+e.message }})()`
	for _, tc := range []struct {
		ranger bool
		want   string
	}{
		{false, "true|noSuchFn is not defined"},
		{true, `false|"noSuchFn" is not defined.`},
	} {
		vm := goja.New()
		if tc.ranger {
			vm.EnableJSR223Bindings()
		}
		value, err := vm.RunString(source)
		if err != nil || value.String() != tc.want {
			t.Errorf("JSR-223=%t: got %v, %v", tc.ranger, value, err)
		}
	}
}

func TestMalformedConditionStillInitializesRequestContext(t *testing.T) {
	p, err := compileScript("condition", "REQ.user; var n = ;")
	if err != nil {
		t.Fatal(err)
	}
	req := model.AccessRequest{User: "alice", UserGroups: []string{"staff"}, UserStore: &model.RangerUserStore{
		UserAttrMapping: map[string]map[string]string{"alice": {}},
	}}
	if got, err := runScript(scriptCondition{program: p, needsJSON: true}, req); got || err == nil {
		t.Fatalf("expected eager context initialization failure, got %v/%v", got, err)
	}
	if got, err := runScript(scriptCondition{program: p}, req); got || err != nil {
		t.Fatalf("expected the initial ctx.result, got %v/%v", got, err)
	}
}
