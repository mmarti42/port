package policyevaluator

import (
	"strings"
	"testing"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/scriptcheck"
)

func TestClosedFunctionUsesActualCallee(t *testing.T) {
	state, err := newScriptRuntime(model.AccessRequest{}, false)
	if err != nil {
		t.Fatal(err)
	}
	p, err := compileScript("replacement", "Function('return true')()")
	if err != nil {
		t.Fatal(err)
	}
	var body string
	err = state.vm.Set("Function", func(s string) func() bool {
		body = s
		return func() bool { return false }
	})
	if err != nil {
		t.Fatal(err)
	}
	value, _, err := state.run(p)
	if err != nil || value == nil || value.ToBoolean() || body != "return true" {
		t.Fatalf("callee received %q, returned %v, error %v", body, value, err)
	}
	if err := state.vm.Set("Function", goja.Null()); err != nil {
		t.Fatal(err)
	}
	value, _, err = state.run(p)
	if err != nil || !goja.IsNull(value) {
		t.Fatalf("non-callable replacement should throw in JS, got %v, %v", value, err)
	}
}

func TestClosedFunctionChecksProvenSourceValue(t *testing.T) {
	p, err := compileScript("policy", "var body='return true';Function(body)()")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.closedFunctions) != 1 || len(p.closedFunctions[0].sourceArguments) != 1 {
		t.Fatal("missing source certificate")
	}
	p.closedFunctions[0].sourceArguments[0] = "return false"
	if _, _, err = runProgram(p, model.AccessRequest{}, false); err == nil || !strings.Contains(err.Error(), "unsupported closed Function invocation") {
		t.Fatalf("mismatching source executed: %v", err)
	}
}

func TestClosedFunctionBoundaries(t *testing.T) {
	for _, source := range []string{
		"var body='return true';body='return false';Function(body)()",
		"var body=String(ctx.getRequestContextAttribute('source'));Function(body)()",
		"function make(source){return Function(source)()};make('return true')",
		"var body='return true';function f(body){return Function(body)()};f('return false')",
		"var f=Function('return true');f.caller",
		"var f=Function('return true');Object.getPrototypeOf(f)",
		"var f=Function('return true');f.bind(null)",
		"function make(){return Function('return true')};var key='arity';make()[key]",
		"var f=Function('return typeof this');f.call(null)",
		"var f=Function('return true');var o={ctx};o.ctx.getUser()",
		"try {Function('return )');false} catch(e){e.message==='some text'}",
		"try {Function('if(true){');false} catch(e){e.name==='SyntaxError'}",
		"try {Function('return )');false} catch(e){var other=e;typeof other.message==='string'}",
		"try {Function('return )');false} catch(undefined){undefined.message==='text'}",
		"Function('a,b','return true')(1,2)",
		"Function('return this')()",
		"Function('return ctx')()",
		"Function('return Math')()",
		"Function('return arguments.length')()",
		"Function('return function(){return true}')()",
		"Function('x','return x')({})",
		"Function('x','return x')(ctx.getUser())",
		"Function('return (')()",
	} {
		if err := scriptcheck.New(false).ValidateStatic("policy", source, true); err == nil {
			t.Errorf("accepted an unchecked constructor or argument in %s", source)
		}
	}
	// A template shares a runtime across its separately validated fragments.
	// A constructor value that outlives its fragment has unknown later uses.
	if err := scriptcheck.New(false).ValidateStatic("request-expression", "var f=Function('return true');f()", false); err == nil {
		t.Fatal("stored function escaped a template fragment")
	}
	for _, source := range []string{
		"function apply(x){try{return Function('v','return v')(x)}catch(e){return true}};apply({})",
		"var f=Function('x','return x');function relay(cb,v){try{return cb(v)}catch(e){return true}};relay(f,{})",
	} {
		if err := scriptcheck.New(false).ValidateStatic("policy", source, true); err != nil {
			t.Fatal(err)
		}
		p, err := compileScript("policy", source)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = runProgram(p, model.AccessRequest{}, false); err == nil || !strings.Contains(err.Error(), "unsupported closed Function invocation") {
			t.Fatalf("expected a hard rejection of a runtime object argument, got %v", err)
		}
	}
}
