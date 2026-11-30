package policyevaluator

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/requestprocessor"
)

// Rhino exposes a Java String as an object inside JavaScript and unwraps it
// when JSR-223 returns the evaluation result. Native JSON strings stay primitive.
func vmText(vm *goja.Runtime, s string) goja.String {
	if utf8.ValidString(s) {
		return vm.ToValue(s).(goja.String)
	}
	return goja.StringFromUTF16(jtext.Units(s))
}

// String() on a Goja value uses UTF-8, replacing unpaired UTF-16 units.
// Recover the original units only on the uncommon ambiguous conversion.
func scriptText(value goja.Value) string {
	primitive := value.ToString()
	s, ok := primitive.(goja.String)
	if !ok {
		return primitive.String()
	}
	ordinary := s.String()
	if !strings.ContainsRune(ordinary, utf8.RuneError) {
		return ordinary
	}
	units := make([]uint16, s.Length())
	for i := range units {
		units[i] = s.CharAt(i)
	}
	return jtext.FromUnits(units)
}

func equalFoldJavaText(a, b string) bool { return requestprocessor.EqualFoldJava(a, b) }

func containsJavaText(s, sub string) bool {
	if utf8.ValidString(sub) || sub == "" {
		return strings.Contains(s, sub)
	}
	// Java String.contains can match just one half of a supplementary character.
	units, needle := jtext.Units(s), jtext.Units(sub)
	for len(units) >= len(needle) {
		if slices.Equal(units[:len(needle)], needle) {
			return true
		}
		units = units[1:]
	}
	return false
}

func scriptString(vm *goja.Runtime, s string) *goja.Object {
	raw := vmText(vm, s)
	o := vm.NewObject().MarkRhinoHost()
	_ = o.SetPrototype(vm.Get("String").ToObject(vm).Get("prototype").ToObject(vm))
	o.SetHostBindingValue(raw)
	method := func(name string, f any) {
		_ = o.DefineDataProperty(name, vm.ToValue(f), goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
	}
	value := func() goja.Value { return raw }
	method("toString", value)
	method("valueOf", value)
	method("toJSON", value)
	method("length", func() int { return raw.Length() })
	method("equals", func(v goja.Value) bool {
		// Rhino passes the Java String "undefined" for an undefined
		// argument to a method taking Object. Null remains a Java null.
		if goja.IsUndefined(v) {
			return s == "undefined"
		}
		return raw.StrictEquals(unwrapScriptString(v))
	})
	method("equalsIgnoreCase", func(v goja.Value) bool { return !goja.IsNull(v) && equalFoldJavaText(s, scriptText(v)) })
	method("contains", func(v goja.Value) bool { return containsJavaText(s, scriptText(v)) })
	return o
}

func unwrapScriptString(v goja.Value) goja.Value {
	if o, ok := v.(*goja.Object); ok {
		if s := o.HostBindingValue(); s != nil {
			return s
		}
	}
	return v
}

func stringFromHost(vm *goja.Runtime, value goja.Value) goja.Value {
	if _, ok := value.(goja.String); ok {
		return scriptString(vm, scriptText(value))
	}
	return value
}
