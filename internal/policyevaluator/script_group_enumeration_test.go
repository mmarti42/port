package policyevaluator

import (
	"slices"
	"strings"
	"testing"

	"github.com/dop251/goja"
	"github.com/dop251/goja/parser"
)

func TestGroupHostEnumerationCapabilityIsLazyAndLocal(t *testing.T) {
	vm := goja.New()
	vm.EnableRhinoIteration(func() { panic(vm.NewTypeError("host enumeration is unsupported")) })
	host := vm.NewObject().MarkRhinoHost()
	var reads []int64
	host.SetRhinoValueEnumerator([]string{"one", "two"}, func(key string) goja.Value {
		reads = append(reads, vm.Get("index").ToInteger())
		return vm.ToValue(key)
	})
	_ = vm.Set("host", host)
	run := func(source string) (goja.Value, error) {
		t.Helper()
		ast, err := parser.ParseFile(nil, "host-enumeration", source, 0, parser.WithRhinoForEach)
		if err != nil {
			t.Fatal(err)
		}
		program, err := goja.CompileAST(ast, false)
		if err != nil {
			t.Fatal(err)
		}
		return vm.RunProgram(program)
	}
	value, err := run("var index=0;var target={};for each(target[index++] in host){break}target[0]==='one'")
	if err != nil || !value.ToBoolean() || !slices.Equal(reads, []int64{1}) {
		t.Fatalf("target evaluation and early exit: value=%v error=%v reads=%v", value, err, reads)
	}
	// Granting value enumeration does not expose ordinary array/object keys.
	if _, err := run("for(var k in host){} true"); err == nil || !strings.Contains(err.Error(), "host enumeration is unsupported") {
		t.Fatalf("ordinary key enumeration crossed the host boundary: %v", err)
	}
	host.EnableRhinoKeyEnumeration()
	reads = nil
	value, err = run("var keys='';for(var k in host)keys+=k;keys==='onetwo'")
	if err != nil || !value.ToBoolean() || len(reads) != 0 {
		t.Fatalf("key enumeration must not inspect method/class values: %v, %v, reads=%v", value, err, reads)
	}
	values := []goja.Value{vm.ToValue("group-one"), goja.Null()}
	host.SetRhinoOrderedValues(values)
	values[0] = vm.ToValue("caller-mutated")
	value, err = run("var n=0;var first='';for(var v of host){if(n++===0)first=v}n===2&&first==='group-one'")
	if err != nil || !value.ToBoolean() {
		t.Fatalf("ordered elements must be private and copied: %v, %v", value, err)
	}
	other := vm.NewObject().MarkRhinoHost()
	_ = vm.Set("other", other)
	if _, err := run("for each(var k in other){} true"); err == nil || !strings.Contains(err.Error(), "host enumeration is unsupported") {
		t.Fatalf("capability leaked to another host: %v", err)
	}
	// The provider is not represented by a script-visible own property.
	if names := host.GetOwnPropertyNames(); len(names) != 0 {
		t.Fatalf("private capability became a JS property: %v", names)
	}
}

func TestGroupMemberChecksOriginalCallDescriptor(t *testing.T) {
	vm := goja.New()
	proto := vm.Get("Function").ToObject(vm).Get("prototype").ToObject(vm)
	original := proto.Get("call").ToObject(vm)
	if !proto.HasOwnDataFunction("call", original) {
		t.Fatal("unmodified intrinsic missing")
	}
	reads := 0
	getter := vm.ToValue(func(goja.FunctionCall) goja.Value { reads++; return original })
	if err := proto.DefineAccessorProperty("call", getter, nil, goja.FLAG_TRUE, goja.FLAG_FALSE); err != nil {
		t.Fatal(err)
	}
	if proto.HasOwnDataFunction("call", original) || reads != 0 {
		t.Fatal("accepted or evaluated a replacement accessor")
	}
}
