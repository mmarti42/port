package policyevaluator

import (
	"strings"
	"unicode/utf16"

	"github.com/dop251/goja"
)

// Rhino exposes a Java String as an object inside JavaScript and unwraps it
// when JSR-223 returns the evaluation result. Native JSON strings stay primitive.
var rangerStringValue = goja.NewSymbol("Ranger Java String")

func scriptString(vm *goja.Runtime, s string) *goja.Object {
	o := vm.NewObject()
	_ = o.SetPrototype(vm.Get("String").ToObject(vm).Get("prototype").ToObject(vm))
	_ = o.DefineDataPropertySymbol(rangerStringValue, vm.ToValue(s), goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
	method := func(name string, f any) {
		_ = o.DefineDataProperty(name, vm.ToValue(f), goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
	}
	value := func() string { return s }
	method("toString", value)
	method("valueOf", value)
	method("toJSON", value)
	method("length", func() int { return len(utf16.Encode([]rune(s))) })
	method("equals", func(v goja.Value) bool {
		v = unwrapScriptString(v)
		return !goja.IsNull(v) && !goja.IsUndefined(v) && vm.ToValue(s).StrictEquals(v)
	})
	method("equalsIgnoreCase", func(v goja.Value) bool { return !goja.IsNull(v) && strings.EqualFold(s, v.String()) })
	method("contains", func(v string) bool { return strings.Contains(s, v) })
	return o
}

func unwrapScriptString(v goja.Value) goja.Value {
	if o, ok := v.(*goja.Object); ok {
		if s := o.GetSymbol(rangerStringValue); s != nil && !goja.IsUndefined(s) {
			return s
		}
	}
	return v
}

func stringFromHost(vm *goja.Runtime, value goja.Value) goja.Value {
	if _, ok := value.(goja.String); ok {
		return scriptString(vm, value.String())
	}
	return value
}
