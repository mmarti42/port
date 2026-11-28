package policyevaluator

import (
	"fmt"
	"strings"
	"sync"

	"github.com/dop251/goja"
)

// These are the own intrinsic names present in the Ranger release's Rhino
// but absent from this pinned Goja. A script can read a member by a computed
// name, including through typeof or an alias. Reporting an unsupported
// extension prevents its absence in Goja from determining a permit/deny.
var rhinoOnlyMembers = map[string][]string{
	"Array":                 {"join", "reverse", "sort", "push", "pop", "shift", "unshift", "splice", "concat", "slice", "indexOf", "lastIndexOf", "every", "filter", "forEach", "map", "some", "find", "findIndex", "findLast", "findLastIndex", "reduce", "reduceRight"},
	"Array.prototype":       {"toSource"},
	"Object":                {"groupBy"},
	"Object.prototype":      {"__lookupGetter__", "__lookupSetter__", "__defineGetter__", "__defineSetter__", "toSource"},
	"Boolean.prototype":     {"toSource"},
	"Number.prototype":      {"toSource"},
	"String":                {"charAt", "charCodeAt", "indexOf", "lastIndexOf", "split", "substring", "toLowerCase", "toUpperCase", "substr", "concat", "slice", "equalsIgnoreCase", "match", "search", "replace", "replaceAll", "localeCompare", "toLocaleLowerCase"},
	"String.prototype":      {"toSource", "bold", "italics", "fixed", "strike", "small", "big", "blink", "sup", "sub", "fontsize", "fontcolor", "link", "anchor", "equals", "equalsIgnoreCase", "isWellFormed", "toWellFormed"},
	"RegExp":                {"multiline", "$*", "input", "$_", "lastMatch", "$&", "lastParen", "$+", "leftContext", "$`", "rightContext", "$'", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9"},
	"RegExp.prototype":      {"toSource", "prefix", "lastIndex"},
	"Date.prototype":        {"toSource", "getYear", "setYear"},
	"Error":                 {"captureStackTrace", "isError", "stackTraceLimit", "prepareStackTrace"},
	"Error.prototype":       {"fileName", "lineNumber", "toSource"},
	"Math":                  {"toSource", "f16round"},
	"JSON":                  {"toSource"},
	"Symbol":                {"isRegExp"},
	"ArrayBuffer.prototype": {"transfer", "transferToFixedLength", "detached"},
	"BigInt.prototype":      {"toSource"},
	"Function.prototype":    {"arity", "toSource"},
}

const rhinoConstructors = "Array Object Boolean Number String RegExp Date Error TypeError RangeError ReferenceError SyntaxError URIError EvalError Map Set WeakMap WeakSet Symbol ArrayBuffer DataView Int8Array Uint8Array Uint8ClampedArray Int16Array Uint16Array Int32Array Uint32Array Float32Array Float64Array BigInt Function"

var gojaOnlyDataViewMethods = []string{"getBigInt64", "getBigUint64", "setBigInt64", "setBigUint64"}

var extensionNames = sync.OnceValue(func() []string {
	names := map[string]bool{"arity": true, "arguments": true, "hasOwnProperty": true, "propertyIsEnumerable": true}
	for _, key := range strings.Fields("Set Map union intersection difference symmetricDifference isSubsetOf isSupersetOf isDisjointFrom groupBy") {
		names[key] = true
	}
	for _, key := range gojaOnlyDataViewMethods {
		names[key] = true
	}
	for _, members := range rhinoOnlyMembers {
		for _, key := range members {
			names[key] = true
		}
	}
	var all []string
	for key := range names {
		all = append(all, key)
	}
	return all
})

func mayInspectIntrinsics(source string) bool {
	// Dynamic indexing, escaped identifiers and property introspection cannot
	// be resolved from a member's literal spelling at compile time.
	if strings.ContainsAny(source, "[\\") || strings.Contains(source, "Object.") || strings.Contains(source, "Reflect") || strings.Contains(source, " in ") {
		return true
	}
	for _, key := range extensionNames() {
		if strings.Contains(source, key) {
			return true
		}
	}
	return false
}

func (c *scriptContext) installIntrinsicGuards() {
	vm := c.vm
	c.installCollectionMethods()
	guard := func(obj *goja.Object, label, key string) {
		get := vm.ToValue(func(goja.FunctionCall) goja.Value {
			c.err = fmt.Errorf("unsupported Ranger Rhino intrinsic %s.%s", label, key)
			panic(vm.NewTypeError(c.err.Error()))
		})
		set := vm.ToValue(func(call goja.FunctionCall) goja.Value {
			if dest, ok := call.This.(*goja.Object); ok {
				if err := dest.DefineDataProperty(key, call.Argument(0), goja.FLAG_TRUE, goja.FLAG_TRUE, goja.FLAG_TRUE); err != nil {
					panic(err)
				}
			}
			return goja.Undefined()
		})
		_ = obj.DefineAccessorProperty(key, get, set, goja.FLAG_TRUE, goja.FLAG_FALSE)
	}
	for label, members := range rhinoOnlyMembers {
		name, _, prototype := strings.Cut(label, ".")
		value := vm.Get(name)
		if value == nil {
			continue
		}
		obj := value.ToObject(vm)
		if name == "Function" {
			obj = c.functionConstructor
		}
		if prototype {
			obj = obj.Get("prototype").ToObject(vm)
		}
		for _, key := range members {
			guard(obj, label, key)
		}
	}
	for _, name := range strings.Fields(rhinoConstructors) {
		ctor := vm.Get(name).ToObject(vm)
		if name == "Function" {
			ctor = c.functionConstructor
		}
		guard(ctor, name, "arity")
		guard(ctor, name, "arguments")
	}
	// These integer DataView methods are present only in Goja. Rhino
	// correctly returns undefined even through a variable or computed lookup.
	proto := vm.Get("DataView").ToObject(vm).Get("prototype").ToObject(vm)
	for _, name := range gojaOnlyDataViewMethods {
		_ = proto.Delete(name)
	}
}
