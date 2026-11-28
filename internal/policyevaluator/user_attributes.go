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

var jsonVariables = regexp.MustCompile("\\b(_ctx|REQ|RES|TAG|TAGNAMES|TAGS|UGA|UG|UGNAMES|URNAMES|USER)\\b")

// userAttributeBindings builds the user section of RangerRequestScriptEvaluator.toJson.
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
	bindings := map[string]any{}
	tagNames := map[string]bool{}
	tags := map[string]map[string]string{}
	tagMap := func(t model.TagForEval) map[string]string {
		values := map[string]string{}
		maps.Copy(values, t.Attributes)
		values["_type"], values["_matchType"] = t.Type, t.MatchType
		return values
	}
	currentTag := map[string]string{}
	for _, t := range r.Tags {
		tagNames[t.Type] = true
		tags[t.Type] = tagMap(t)
	}
	if len(r.Tags) > 0 && r.CurrentTag != nil {
		currentTag = tagMap(*r.CurrentTag)
	}
	roles := sortedNames(r.UserRoles)
	tagList := slices.Sorted(maps.Keys(tagNames))
	if tagList == nil {
		tagList = []string{}
	}
	bindRangerMacros(ctx, r, user, groupNames, roles, all, tagList, initAttributes)
	bindScriptObjects(ctx, r, bindings, groupNames, roles, tagList, initAttributes)
	if !needsJSON {
		return bindings, nil
	}
	if r.NullUserGroup {
		// The only member is null (sorting a mixed set failed during init).
		// JsonUtils.objectToJson returns null for the map keyed by this
		// group. The prelude sets _ctx and J before accessing _ctx.request.
		bindings["_ctx"] = goja.Null()
		bindings["J"] = ctx.vm.Get("JSON").ToObject(ctx.vm).Get("stringify")
		return bindings, nil
	}
	uga := map[string]any{"sVal": first, "mVal": all}
	resource := map[string]any{}
	for k, v := range r.Resource.Elements {
		resource[k] = v
	}
	resource["_ownerUser"] = r.Resource.OwnerUser
	access := r.AccessType
	if r.IsAny() {
		access = "_any"
	}
	scope := r.ResourceMatchingScope
	if scope == "" {
		scope = "SELF"
	}
	optional := func(v string) any {
		if v == "" {
			return nil
		}
		return v
	}
	req := map[string]any{"accessType": access, "action": optional(r.Action), "clientIPAddress": optional(r.ClientIPAddress),
		"clientType": optional(r.ClientType), "clusterName": optional(r.ClusterName), "clusterType": optional(r.ClusterType),
		"forwardedAddresses": append([]string{}, r.ForwardedIPAddresses...), "remoteIPAddress": optional(r.RemoteIPAddress),
		"requestData": optional(r.RequestData), "resource": resource, "resourceMatchingScope": scope, "user": r.User,
		"userGroups": groupNames, "userRoles": roles, "userAttributes": user, "userGroupAttributes": groupAttributes, "uga": uga}
	if r.ClientIPSpecified {
		req["clientIPAddress"] = r.ClientIPAddress
	}
	if r.ActionSpecified {
		req["action"] = r.Action
	}
	if r.ClientTypeSpecified {
		req["clientType"] = r.ClientType
	}
	if r.RequestDataSpecified {
		req["requestData"] = r.RequestData
	}
	if r.ClusterNameSpecified {
		req["clusterName"] = r.ClusterName
	}
	if r.ClusterTypeSpecified {
		req["clusterType"] = r.ClusterType
	}
	if r.RemoteIPSpecified {
		req["remoteIPAddress"] = r.RemoteIPAddress
	}
	if r.AccessTime != nil {
		req["accessTime"] = r.AccessTime.UnixMilli()
	}
	values := map[string]any{"request": req, "tags": tags, "tagNames": tagList, "tag": currentTag}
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
	bindings["_ctx"], bindings["J"] = obj, jsonObject.Get("stringify")
	for name, key := range map[string]string{"REQ": "request", "TAGS": "tags", "TAGNAMES": "tagNames", "TAG": "tag"} {
		bindings[name] = obj.Get(key)
	}
	request := obj.Get("request").ToObject(ctx.vm)
	for name, key := range map[string]string{"USER": "userAttributes", "UG": "userGroupAttributes", "UGNAMES": "userGroups", "URNAMES": "userRoles", "RES": "resource", "UGA": "uga"} {
		bindings[name] = request.Get(key)
	}
	return bindings, nil
}
