package policyevaluator

import (
	"fmt"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

// getUserGroups is a Set; toArray returns a fresh, fixed-length Object[].
// The request's nullable group decoder already preserves the null key's bucket.
func scriptGroupSet(c *scriptContext, request model.AccessRequest) *goja.Object {
	vm := c.vm
	names := request.GroupArrayNames()
	values := make([]any, 0, len(names)+1)
	for i := 0; i <= len(names); i++ {
		if request.NullUserGroup && i == request.NullGroupAt {
			values = append(values, nil)
		}
		if i < len(names) {
			values = append(values, names[i])
		}
	}

	unsupported := func(operation string) {
		c.err = fmt.Errorf("unsupported operation on the Ranger group array: %s", operation)
		panic(vm.NewTypeError(c.err.Error()))
	}
	set := scriptListWithArray(vm, values, func(items []any, call goja.FunctionCall) *goja.Object {
		if len(call.Arguments) != 0 {
			unsupported("toArray with arguments")
		}
		entries := make([]goja.Value, len(items))
		for i, item := range items {
			entries[i] = vm.ToValue(item)
		}
		return vm.NewRhinoGroupArray(entries, unsupported)
	})
	// Rhino coerces a NativeJavaObject backed by Set through the Java
	// collection's string representation. Ordered values include null.
	_ = set.DefineDataPropertySymbol(goja.SymToPrimitive, vm.ToValue(func() goja.Value {
		return vmText(vm, model.JavaValueString(values))
	}), goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
	return set
}
