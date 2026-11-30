package policyevaluator

import (
	"fmt"
	"strings"

	"github.com/dop251/goja"
)

// NativeJavaMethod.decompile on the pinned Rhino/JDK. These strings describe
// methods; the facade never looks up or invokes a Java method by signature.
var groupMemberSignatures = map[string]string{
	"getClass":       "java.lang.Class getClass()",
	"wait":           "void wait(long,int)\nvoid wait()\nvoid wait(long)",
	"notifyAll":      "void notifyAll()",
	"notify":         "void notify()",
	"remove":         "boolean remove(java.lang.Object)",
	"iterator":       "java.util.Iterator iterator()",
	"removeAll":      "boolean removeAll(java.util.Collection)",
	"stream":         "java.util.stream.Stream stream()",
	"hashCode":       "int hashCode()",
	"toArray":        "java.lang.Object[] toArray()\njava.lang.Object[] toArray(java.util.function.IntFunction)\njava.lang.Object[] toArray(java.lang.Object[])",
	"parallelStream": "java.util.stream.Stream parallelStream()",
	"add":            "boolean add(java.lang.Object)",
	"spliterator":    "java.util.Spliterator spliterator()",
	"forEach":        "void forEach(java.util.function.Consumer)",
	"containsAll":    "boolean containsAll(java.util.Collection)",
	"isEmpty":        "boolean isEmpty()",
	"clear":          "void clear()",
	"removeIf":       "boolean removeIf(java.util.function.Predicate)",
	"contains":       "boolean contains(java.lang.Object)",
	"size":           "int size()",
	"addAll":         "boolean addAll(java.util.Collection)",
	"equals":         "boolean equals(java.lang.Object)",
	"toString":       "java.lang.String toString()",
	"retainAll":      "boolean retainAll(java.util.Collection)",
}

const groupSetClass = "java.util.Collections$UnmodifiableSet"

func installMemberAccess(c *scriptContext, members map[string]goja.Value, signatures map[string]string, javaClass string, set *goja.Object, values []goja.Value) {
	vm := c.vm
	texts := make(map[goja.Value]goja.String)
	class := members["class"]
	className := scriptString(vm, javaClass)
	formatMethod := vm.ToValue(func(call goja.FunctionCall) goja.Value {
		if obj, ok := call.This.(*goja.Object); ok && obj != class {
			if text := texts[obj]; text != nil {
				return text
			}
		}
		c.rejectGroupMember("method toString receiver")
		return nil
	})
	formatClass := vm.ToValue(func(call goja.FunctionCall) goja.Value {
		if call.This != class {
			c.rejectGroupMember("class toString receiver")
		}
		return scriptString(vm, "class "+javaClass)
	})
	for name, member := range members {
		text := "function " + name + "() {/*\n" + signatures[name] + "\n*/}\n"
		if name == "class" {
			text = "class " + javaClass
		}
		texts[member] = vmText(vm, text)
		read := func(key string) goja.Value {
			if name == "class" {
				switch key {
				case "name":
					return className
				case "toString":
					return formatClass
				}
				return nil
			}
			switch key {
			case "name":
				return vm.ToValue(name)
			case "length", "arity":
				return vm.ToValue(0)
			case "toString":
				return formatMethod
			case "valueOf":
				return c.groupValueOf
			case "call", "apply":
				if set == nil {
					return nil
				}
				switch name {
				case "size", "isEmpty", "contains", "toString":
					fn := c.groupFunctionCall
					if key == "apply" {
						fn = c.groupFunctionApply
					}
					if !c.groupFunctionPrototype.HasOwnDataFunction(key, fn) {
						c.rejectGroupMember("modified Function.prototype." + key)
					}
					return fn
				}
			}
			return nil
		}
		var invoke func(goja.FunctionCall) goja.Value
		switch name {
		case "getClass", "size", "isEmpty", "contains", "toString":
			if set != nil {
				invoke = func(call goja.FunctionCall) goja.Value {
					return c.callGroupMethod(name, set, values, call)
				}
			}
		}
		member.(*goja.Object).SetRhinoOpaqueAccess(texts[member], read, invoke)
	}
}

func (c *scriptContext) rejectGroupMember(operation string) {
	c.err = fmt.Errorf("use of enumerated Java group member is unsupported: %s", operation)
	panic(c.vm.NewTypeError("%s", c.err))
}

func (c *scriptContext) callGroupMethod(name string, set *goja.Object, values []goja.Value, call goja.FunctionCall) goja.Value {
	vm := c.vm
	if name == "contains" && len(call.Arguments) == 0 {
		panic(vm.NewRhinoInternalError("Can't find method java.util.Set.contains()."))
	}
	if (name == "contains" && len(call.Arguments) != 1) || (name != "contains" && len(call.Arguments) != 0) {
		c.rejectGroupMember(name + " argument signature")
	}
	if call.This != set {
		if call.This == nil || goja.IsUndefined(call.This) || goja.IsNull(call.This) || call.This == vm.GlobalObject() {
			// Rhino reports different receivers for a global binding, a
			// local reference and an explicit undefined this. Preserve
			// the error class; inspecting ambiguous details stays guarded.
			err := vm.NewRhinoInternalError("")
			get := vm.ToValue(func(goja.FunctionCall) goja.Value {
				c.rejectGroupMember(name + " detached receiver message")
				return nil
			})
			_ = err.DefineAccessorProperty("message", get, nil, goja.FLAG_FALSE, goja.FLAG_FALSE)
			panic(err)
		}
		c.rejectGroupMember(name + " receiver")
	}
	switch name {
	case "size":
		return vm.ToValue(len(values))
	case "isEmpty":
		return vm.ToValue(len(values) == 0)
	case "contains":
		arg := call.Argument(0)
		if obj, ok := arg.(*goja.Object); ok {
			arg = obj.HostBindingValue()
		}
		if _, ok := arg.(goja.String); !ok && !goja.IsNull(arg) {
			c.rejectGroupMember("contains argument")
		}
		for _, v := range values {
			if o, ok := v.(*goja.Object); ok {
				v = o.HostBindingValue()
			}
			if v.StrictEquals(arg) {
				return vm.ToValue(true)
			}
		}
		return vm.ToValue(false)
	case "toString":
		parts := make([]string, len(values))
		for i, v := range values {
			parts[i] = scriptText(v)
		}
		return scriptString(vm, "["+strings.Join(parts, ", ")+"]")
	}
	c.rejectGroupMember(name)
	return nil
}
