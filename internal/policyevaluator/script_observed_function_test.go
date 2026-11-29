package policyevaluator

import (
	"errors"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/scriptcheck"
)

func TestObservedFunctionResultDoesNotEscape(t *testing.T) {
	for _, source := range []string{
		"Function('return {}')()",
		"var result=Function('return {}')();typeof result==='object'",
		"Boolean(Function('return {}')())",
		"typeof Function('return {field:1}')().field",
		"typeof (Function('return {}')() || false)",
		"!!Function('return {get field(){return 1}}')()",
		"!!Function('return {__proto__:null}')()",
		"!!Function('return {[\"field\"]:1}')()",
		"!!Function('return {field:ctx}')()",
		"!!Function('return {field:this}')()",
		"!!Function('return {field:function(){}}')()",
		"!!Function('return [1]')()",
		"!!Function('value','return {value}')(ctx.getUser())",
	} {
		if err := scriptcheck.New(false).ValidateStatic("policy", source, true); err == nil {
			t.Errorf("accepted unchecked object or result use: %s", source)
		}
	}
	const opaqueArgument = "function observe(v){try{return !!Function('arg','return {arg}')(v)}catch(e){return true}};observe({})"
	if err := scriptcheck.New(false).ValidateStatic("policy", opaqueArgument, true); err != nil {
		t.Fatal(err)
	}
	p, err := compileScript("policy", opaqueArgument)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := runProgram(p, model.AccessRequest{}, false); err == nil || !strings.Contains(err.Error(), "unsupported closed Function invocation") {
		t.Fatalf("runtime non-scalar argument: %v", err)
	}
	const restricted = "typeof Function('return {value:eval(\"true\")}')()==='object'"
	p, err = compileScript("policy", restricted)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := runProgram(p, model.AccessRequest{}, false); !errors.Is(err, ErrEvalDisabled) {
		t.Fatalf("expected product eval denial, got %v", err)
	}
}

func TestObservedFunctionResultUsesActualConstructor(t *testing.T) {
	state, err := newScriptRuntime(model.AccessRequest{}, false)
	if err != nil {
		t.Fatal(err)
	}
	p, err := compileScript("policy", "typeof Function('return {}')()==='string'")
	if err != nil {
		t.Fatal(err)
	}
	if err := state.vm.Set("Function", func(string) func() string {
		return func() string { return "local" }
	}); err != nil {
		t.Fatal(err)
	}
	value, _, err := state.run(p)
	if err != nil || value == nil || !value.ToBoolean() {
		t.Fatalf("replaced constructor result: %v, %v", value, err)
	}
}
