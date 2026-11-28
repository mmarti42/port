package policyevaluator

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

// userAttributeBindings builds the user section of RangerRequestScriptEvaluator.toJson.
var jsonVariables = regexp.MustCompile("\\b(_CTX|REQ|RES|TAG|TAGNAMES|TAGS|UGA|UG|UGNAMES|URNAMES|USER)\\b")

func userAttributeBindings(ctx *scriptContext, r model.AccessRequest, needsJSON bool, initAttributes func()) (map[string]any, error) {
	var users, groups map[string]map[string]string
	if r.UserStore != nil {
		users, groups = r.UserStore.UserAttrMapping, r.UserStore.GroupAttrMapping
	}
	named := func(name string, source map[string]string) map[string]string {
		attrs := make(map[string]string, len(source)+1)
		maps.Copy(attrs, source)
		attrs["_name"] = name
		return attrs
	}
	sortedNames := func(names []string) []string {
		result := append([]string{}, names...)
		slices.Sort(result)
		return slices.Compact(result)
	}
	user := named(r.User, users[r.User])
	groupNames := sortedNames(r.UserGroups)
	groupAttributes := make(map[string]map[string]string, len(groupNames))
	first := map[string]string{}
	all := map[string][]string{}
	for _, name := range groupNames {
		attrs := named(name, groups[name])
		groupAttributes[name] = attrs
		for k, v := range attrs {
			if _, ok := first[k]; !ok {
				first[k] = v
			}
			all[k] = append(all[k], v)
		}
	}
	hasUserAttr := func(key string) bool { initAttributes(); _, ok := user[key]; return ok }
	hasUgAttr := func(key string) bool { initAttributes(); _, ok := first[key]; return ok }
	ctx.methods["hasUserAttr"] = ctx.vm.ToValue(hasUserAttr)
	ctx.methods["hasUgAttr"] = ctx.vm.ToValue(hasUgAttr)
	bindings := map[string]any{"HAS_USER_ATTR": hasUserAttr, "HAS_UG_ATTR": hasUgAttr}
	if !needsJSON {
		return bindings, nil
	}
	values := map[string]any{
		"USER": user, "UGNAMES": groupNames, "URNAMES": sortedNames(r.UserRoles),
		"UG": groupAttributes, "UGA": map[string]any{"sVal": first, "mVal": all},
	}
	// The Java prelude uses JSON.parse, producing actual JavaScript arrays and
	// objects without exposing the mutable attribute maps held by the context.
	wire, err := json.Marshal(values)
	if err != nil {
		return nil, err
	}
	jsonObject := ctx.vm.Get("JSON").ToObject(ctx.vm)
	parse, ok := goja.AssertFunction(jsonObject.Get("parse"))
	if !ok {
		return nil, fmt.Errorf("JavaScript JSON.parse is unavailable")
	}
	result, err := parse(jsonObject, ctx.vm.ToValue(string(wire)))
	if err != nil {
		return nil, err
	}
	obj := result.ToObject(ctx.vm)
	for _, key := range obj.Keys() {
		bindings[key] = obj.Get(key)
	}
	return bindings, nil
}
