package policyevaluator

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

// Java collection methods used by Ranger scripts. Every object belongs to a
// single request VM, including the arrays returned by toArray or map.keySet.
func scriptList(vm *goja.Runtime, values []any) *goja.Object {
	return scriptListWithArray(vm, values, func(items []any, _ goja.FunctionCall) *goja.Object { return vm.NewArray(items...).MarkRhinoHost() })
}

func scriptListWithArray(vm *goja.Runtime, values []any, toArray func([]any, goja.FunctionCall) *goja.Object) *goja.Object {
	items := make([]any, len(values))
	for i, v := range values {
		if text, ok := v.(string); ok {
			items[i] = scriptString(vm, text)
		} else {
			items[i] = stringFromHost(vm, vm.ToValue(v))
		}
	}
	array := vm.NewArray(items...).MarkRhinoCollection()
	array.SetHostBindingReference(scriptLogCollection(values))
	method := func(name string, fn any) {
		_ = array.DefineDataProperty(name, vm.ToValue(fn), goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
	}
	method("size", func() int { return len(values) })
	method("isEmpty", func() bool { return len(values) == 0 })
	method("contains", func(value goja.Value) bool {
		needle := unwrapScriptString(value)
		return slices.ContainsFunc(items, func(v any) bool { return unwrapScriptString(vm.ToValue(v)).StrictEquals(needle) })
	})
	method("get", func(i int) goja.Value {
		if i < 0 || i >= len(values) {
			panic(vm.NewTypeError("index outside Java list"))
		}
		return vm.ToValue(items[i])
	})
	method("toArray", func(call goja.FunctionCall) goja.Value { return toArray(items, call) })
	return array
}

func stringCollection(vm *goja.Runtime, values []string) *goja.Object {
	items := make([]any, len(values))
	for i, v := range values {
		items[i] = v
	}
	return scriptList(vm, items)
}

func scriptMap(vm *goja.Runtime, values map[string]string) *goja.Object {
	object := vm.NewObject().MarkRhinoHost()
	for k, v := range values {
		_ = object.Set(k, scriptString(vm, v))
	}
	method := func(name string, fn any) {
		_ = object.DefineDataProperty(name, vm.ToValue(fn), goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
	}
	method("get", func(k string) goja.Value {
		if v, ok := values[k]; ok {
			return scriptString(vm, v)
		}
		return goja.Null()
	})
	method("containsKey", func(k string) bool { _, ok := values[k]; return ok })
	method("size", func() int { return len(values) })
	method("isEmpty", func() bool { return len(values) == 0 })
	method("keySet", func() *goja.Object { return stringCollection(vm, slices.Sorted(maps.Keys(values))) })
	return object
}

func scriptDate(vm *goja.Runtime, at time.Time) *goja.Object {
	o := vm.NewObject().MarkRhinoHost()
	getTime := func(v goja.Value) int64 {
		if goja.IsNull(v) || goja.IsUndefined(v) {
			panic(vm.NewTypeError("expected a Java date"))
		}
		fn, ok := goja.AssertFunction(v.ToObject(vm).Get("getTime"))
		if !ok {
			panic(vm.NewTypeError("expected a Java date"))
		}
		millis, err := fn(v)
		if err != nil {
			panic(err)
		}
		return millis.ToInteger()
	}
	t := at.UnixMilli()
	_ = o.Set("getTime", func() int64 { return t })
	_ = o.Set("before", func(v goja.Value) bool { return t < getTime(v) })
	_ = o.Set("after", func(v goja.Value) bool { return t > getTime(v) })
	_ = o.Set("equals", func(v goja.Value) bool { return !goja.IsNull(v) && !goja.IsUndefined(v) && t == getTime(v) })
	_ = o.Set("compareTo", func(v goja.Value) int { return cmp.Compare(t, getTime(v)) })
	return o
}

func bindScriptObjects(c *scriptContext, r model.AccessRequest, globals map[string]any, groups, roles, tagNames []string, init func()) {
	vm := c.vm
	bind := func(name string, fn any) { c.methods[name] = vm.ToValue(fn) }
	bind("getResource", func() goja.Value {
		if r.ContextResource == "" {
			return goja.Null()
		}
		return vm.ToValue(r.ContextResource)
	})
	bind("getResourceZone", func() string {
		if len(r.ResourceZones) == 1 {
			return r.ResourceZones[0]
		}
		return ""
	})
	bind("getResourceZones", func() *goja.Object { return stringCollection(vm, r.ResourceZones) })
	var groupSet *goja.Object
	getGroups := func() *goja.Object {
		if groupSet == nil {
			groupSet = markScriptGroupEnumeration(c, scriptGroupSet(c, r), len(r.UserGroups) == 0 && !r.NullUserGroup)
		}
		return groupSet
	}
	bind("getUserGroups", getGroups)
	var emptyRoleMembers map[string]goja.Value
	bind("getUserRoles", func() *goja.Object {
		roleSet := stringCollection(vm, roles)
		roleSet.SetRhinoValueEnumerator(groupHostMemberNames, func(name string) goja.Value {
			if name == "empty" {
				return vm.ToValue(len(roles) == 0)
			}
			if len(roles) != 0 {
				// Both wrappers use JavaMembers for Collections.UnmodifiableSet.
				getGroups()
				return c.groupHostMembers[name]
			}
			if emptyRoleMembers == nil {
				emptyRoleMembers = newJavaMembers(c, "role", groupMemberSignatures)
				installMemberAccess(c, emptyRoleMembers, groupMemberSignatures, "java.util.Collections$EmptySet", nil, nil)
			}
			return emptyRoleMembers[name]
		})
		roleSet.EnableRhinoKeyEnumeration()
		return roleSet
	})
	bind("getAllTagTypes", func() *goja.Object { init(); return stringCollection(vm, tagNames) })
	bind("getAccessTime", func() *goja.Object {
		at := time.Now()
		if r.AccessTime != nil {
			at = r.AccessTime.Time
		}
		return scriptDate(vm, at)
	})
	asDate := func(text string) goja.Value {
		if at, ok := parseTagDate(text); ok {
			return scriptDate(vm, at)
		}
		return goja.Null()
	}
	bind("getAsDate", asDate)
	var tag goja.Value = goja.Null()
	var attrs map[string]string
	if t := r.CurrentTag; t != nil {
		attrs = t.Attributes
		o := vm.NewObject().MarkRhinoHost()
		// A Rhino NativeJavaObject has no JavaScript Object.prototype methods.
		// In particular a missing bean member is distinct from a tag attribute.
		_ = o.SetPrototype(nil)
		_ = o.Set("getType", func() *goja.Object { return scriptString(vm, t.Type) })
		_ = o.Set("getAttributes", func() *goja.Object { return scriptMap(vm, attrs) })
		_ = o.Set("getMatchType", func() *goja.Object { return scriptString(vm, t.MatchType) })
		_ = o.Set("type", scriptString(vm, t.Type))
		_ = o.Set("attributes", scriptMap(vm, attrs))
		tag = o
	}
	globals["tag"], globals["tagAttr"] = tag, scriptMap(vm, attrs)
	bind("getCurrentTag", func() goja.Value { return tag })
	forType := func(kind string) []map[string]string {
		if strings.TrimSpace(kind) == "" || len(r.Tags) == 0 {
			return nil
		}
		all := []map[string]string{}
		for _, t := range r.Tags {
			if t.Type == kind && len(t.Attributes) > 0 {
				all = append(all, t.Attributes)
			}
		}
		return all
	}
	bind("getTagAttributes", func(kind string) goja.Value {
		if all := forType(kind); len(all) > 0 {
			return scriptMap(vm, all[0])
		}
		return goja.Null()
	})
	bind("getTagAttributesForAllMatchingTags", func(kind string) goja.Value {
		all := forType(kind)
		if all == nil {
			return goja.Null()
		}
		items := make([]any, len(all))
		for i, a := range all {
			items[i] = scriptMap(vm, a)
		}
		return scriptList(vm, items)
	})
	bind("getAttributeNames", func(kind string) goja.Value {
		if all := forType(kind); len(all) > 0 {
			return stringCollection(vm, slices.Sorted(maps.Keys(all[0])))
		}
		return goja.Null()
	})
	bind("getTagAttributeAsDate", func(kind, attr string) goja.Value {
		if all := forType(kind); len(all) > 0 {
			return asDate(all[0][attr])
		}
		return goja.Null()
	})
	bind("getAttributeValueForAllMatchingTags", func(call goja.FunctionCall) goja.Value {
		kind, attr := call.Argument(0), call.Argument(1)
		if goja.IsNull(kind) || goja.IsNull(attr) || strings.TrimSpace(attr.String()) == "" {
			return goja.Null()
		}
		all := forType(kind.String())
		if all == nil {
			return goja.Null()
		}
		var values []string
		for _, a := range all {
			if v, ok := a[attr.String()]; ok {
				values = append(values, v)
			}
		}
		slices.SortFunc(values, model.CompareJavaStrings)
		return stringCollection(vm, values)
	})
}
