package policyevaluator

import (
	"fmt"
	"strconv"

	"github.com/dop251/goja"
)

// JDK 17 Collections.UnmodifiableSet's public member names in Rhino 1.9.1
// JavaMembers.getIds() HashMap order. Ranger exposes this set, not its members,
// to NativeJavaObject enumeration. The pinned Java fixture checks every slot.
var groupHostMemberNames = []string{
	"getClass", "wait", "notifyAll", "notify", "remove", "empty", "iterator",
	"removeAll", "stream", "hashCode", "toArray", "parallelStream", "class",
	"add", "spliterator", "forEach", "containsAll", "isEmpty", "clear",
	"removeIf", "contains", "size", "addAll", "equals", "toString", "retainAll",
}

func markScriptGroupEnumeration(c *scriptContext, object *goja.Object, empty bool) *goja.Object {
	if c.groupHostMembers == nil {
		c.groupHostMembers = make(map[string]goja.Value, len(groupHostMemberNames)-1)
		for _, name := range groupHostMemberNames {
			if name == "empty" {
				continue
			}
			unsupported := func() {
				c.err = fmt.Errorf("use of enumerated Java group member %q is unsupported", name)
				panic(c.vm.NewTypeError("%s", c.err))
			}
			typeOf := func() goja.String { return c.vm.ToValue("function").(goja.String) }
			if name == "class" {
				typeOf = func() goja.String {
					// JavaMembers' bean getter returns a raw Class. ScriptRuntime
					// typeof rejects it with this catchable InternalError.
					panic(c.vm.NewRhinoInternalError("Invalid JavaScript value of type java.lang.Class"))
				}
			}
			c.groupHostMembers[name] = c.vm.NewRhinoOpaqueHost(typeOf, unsupported)
		}
	}
	object.SetRhinoValueEnumerator(groupHostMemberNames, func(name string) goja.Value {
		if name == "empty" {
			return c.vm.ToValue(empty)
		}
		return c.groupHostMembers[name]
	})
	object.EnableRhinoKeyEnumeration()
	// JavaIterableIterator reads the immutable Set directly. Array.prototype
	// mutations must not affect the facade's ordered element iteration.
	values := make([]goja.Value, int(object.Get("length").ToInteger()))
	for i := range values {
		values[i] = object.Get(strconv.Itoa(i))
	}
	object.SetRhinoOrderedValues(values)
	installGroupMemberAccess(c, object, values)
	return object
}
