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

func newJavaMembers(c *scriptContext, kind string, signatures map[string]string) map[string]goja.Value {
	members := make(map[string]goja.Value, len(signatures)+1)
	add := func(name string) {
		unsupported := func() {
			c.err = fmt.Errorf("use of enumerated Java %s member %q is unsupported", kind, name)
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
		members[name] = c.vm.NewRhinoOpaqueHost(typeOf, unsupported)
	}
	for name := range signatures {
		add(name)
	}
	add("class")
	return members
}

func markScriptGroupEnumeration(c *scriptContext, object *goja.Object, empty bool) *goja.Object {
	if c.groupHostMembers == nil {
		c.groupHostMembers = newJavaMembers(c, "group", groupMemberSignatures)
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
	installMemberAccess(c, c.groupHostMembers, groupMemberSignatures, groupSetClass, object, values)
	_ = object.DefineDataProperty("toString", c.groupHostMembers["toString"], goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
	return object
}
