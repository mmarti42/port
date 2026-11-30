package policyevaluator

import (
	"strings"
	"testing"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/scriptcheck"
)

func TestClosedFunctionUsesActualCallee(t *testing.T) {
	for _, script := range []string{"Function('return true')()", "Function(false?'return false':'return true')()"} {
		t.Run(script, func(t *testing.T) { checkClosedFunctionCallee(t, script) })
	}
}

func checkClosedFunctionCallee(t *testing.T, script string) {
	t.Helper()
	state, err := newScriptRuntime(model.AccessRequest{}, false)
	if err != nil {
		t.Fatal(err)
	}
	p, err := compileScript("replacement", script)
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
		"var body='return true';body=String(ctx.getUser());Function(body)()",
		"var body=String(ctx.getRequestContextAttribute('source'));Function(body)()",
		"function make(source){return Function(source)()};make(String(ctx.getUser()))",
		"function make(source){return Function(source)()};make('return true');make(String(ctx.getUser()))",
		"function make(source){return Function(source)()};var alias=make;alias('return true')",
		"function make(source){return Function(source)()};var alias=make;make('return true')",
		"function make(source){return Function(source)()};make()",
		"var a='return true';function change(){a=String(ctx.getUser())};if(false){change()};Function(a)()",
		"var a='return true';a+='';Function(a)()",
		"var a='return true';var b=a;function use(b){return Function(b)()};use('return false')",
		"var a='return true';Function(true?a:'return ctx')()",
		"var val=String(ctx.getUser());Function(true?'return true':val)()",
		"var a='return true';var fn=Function(true?a:'return false');fn()",
		"var a='return true';Function('v',true?a:'return false')(ctx.getUser())",
		"Function(ctx.getUser().methodOutsideTheProfile()?'return true':'return false')()",
		"function before(){return Function(a)()};var b=before(),a='return true';b",
		"var src='return false';if(true){src=String(ctx.getUser())};Function(src)()",
		"function make(source){return Function(source)()};make('return true');make()",
		"function make(source){return Function(source)()};function f(){return make};f()('return true')",
		"var src='return false';Function(true?src:'return true').name",
		"var body='return true';function f(body){return Function(body)()};f('return false')",
		"var f=Function('return true');f.caller",
		"var f=Function('return true');Object.getPrototypeOf(f)",
		"var f=Function('return true');f.bind(null)",
		"function make(){return Function('return true')};var key='arity';make()[key]",
		"var f=Function('return typeof this');f.call(null)",
		"var f=Function('return true');var o={ctx};o.ctx.getUser()",
		"try {Function('return 1 + ;');false} catch(e){e.message==='some text'}",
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

func TestFiniteFunctionSelectsOriginalSource(t *testing.T) {
	const src = "var code=false?'return true':'return false';try{Function(code)()}catch(e){true}"
	p, err := compileScript("finite", src)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.closedFunctions) != 1 || len(p.closedFunctions[0].alternatives) != 2 {
		t.Fatal("missing alternative bodies")
	}
	for i := range p.closedFunctions[0].alternatives {
		p.closedFunctions[0].alternatives[i].sourceArguments = []string{"return true"}
	}
	if _, _, err := runProgram(p, model.AccessRequest{}, false); err == nil || !strings.Contains(err.Error(), "unsupported closed Function invocation") {
		t.Fatalf("unexpected source passed the runtime check: %v", err)
	}
}

func TestFiniteFunctionConcurrentRequests(t *testing.T) {
	p, err := compileScript("condition", "var body=String(ctx.getUser())==='alice'?'return true':'return false';Function(body)()")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		for _, user := range []string{"alice", "bob"} {
			t.Run(user, func(t *testing.T) {
				t.Parallel()
				result, _, err := runProgram(p, model.AccessRequest{User: user}, false)
				if err != nil || result == nil || result.ToBoolean() != (user == "alice") {
					t.Fatalf("user=%s result=%v error=%v", user, result, err)
				}
			})
		}
	}
}
