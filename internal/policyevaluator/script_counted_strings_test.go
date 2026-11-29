package policyevaluator

import (
	"errors"
	"testing"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

func TestCountedPrototypeReceiverAndType(t *testing.T) {
	const script = "var source=Object.create(ctx.getUser());var n=0;for each(var v in source)n++;n===58"
	program, err := compileScript("condition", script)
	if err != nil {
		t.Fatal(err)
	}
	state, err := newScriptRuntime(model.AccessRequest{User: "alice"}, false)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	object := state.vm.Get("Object").ToObject(state.vm)
	if err = object.Set("create", func(goja.FunctionCall) goja.Value { calls++; return goja.Null() }); err != nil {
		t.Fatal(err)
	}
	_, _, err = state.run(program)
	if err == nil || state.ctx.err == nil || calls != 0 {
		t.Fatalf("unexpected create receiver: calls %d, error %v, host error %v", calls, err, state.ctx.err)
	}
	other, err := newScriptRuntime(model.AccessRequest{User: "alice"}, false)
	if err != nil {
		t.Fatal(err)
	}
	create := other.vm.Get("Object").ToObject(other.vm).Get("create")
	checked, ok := goja.AssertFunction(other.vm.Get(countedStringPrototypeBinding))
	if !ok {
		t.Fatal("missing counted prototype binding")
	}
	if _, err := checked(goja.Undefined(), create, other.vm.NewObject()); err == nil || other.ctx.err == nil {
		t.Fatal("untyped object accepted as a request string")
	}
	eval, err := compileScript("condition", "var o=Object.create(ctx.getUser());var n=0;for each(var m in o)n++;eval('true')")
	if err != nil {
		t.Fatal(err)
	}
	if allow, err := runScript(scriptCondition{program: eval}, model.AccessRequest{User: "alice"}); allow || !errors.Is(err, ErrEvalDisabled) {
		t.Fatalf("expected product eval denial: %v, %v", allow, err)
	}
}
