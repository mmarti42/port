package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/policystore"
)

// Original TestPolicyEngine accepts plugin-local flags, role-to-member maps,
// and pre-enriched requests. Feed the same information through the production
// Store's service-config and full-document interfaces.
func apacheConfiguredEvaluator(data []byte, input suite) (replay, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	def := input.ServiceDef
	def.Name = "greenplum"
	// The Store expects a Greenplum export. Keep the original matcher,
	// hierarchy and grants, and map the source component name consistently
	// on the resource and zone policies, including policies added by a delta.
	if err := mapFixtureServiceType(doc, input.ServiceDef.Name, def.Name); err != nil {
		return nil, err
	}
	var err error
	doc["serviceDef"], err = json.Marshal(def)
	if err != nil {
		return nil, err
	}
	if src := input.TagPolicyInfo; src != nil {
		tagDef, err := policyengine.NormalizeTagServiceDef(src.ServiceDef, input.ServiceDef.Name)
		if err != nil {
			return nil, err
		}
		tagDef.ContextEnrichers = src.ServiceDef.ContextEnrichers
		var policies []model.Policy
		for _, p := range src.TagPolicies {
			if selected, ok := policyengine.NormalizeTagPolicy(p, input.ServiceDef.Name); ok {
				policies = append(policies, selected)
			}
		}
		doc["tagPolicies"], err = json.Marshal(map[string]any{"serviceName": src.ServiceName, "serviceDef": tagDef, "policies": policies, "serviceConfig": src.ServiceConfig})
		if err != nil {
			return nil, err
		}
	}
	data, err = json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	options := policystore.Options{TagResourceDir: input.tagResourceDir, AuditExcludeUsers: input.AuditExcludedUsers, AuditExcludeGroups: input.AuditExcludedGroups, AuditExcludeRoles: input.AuditExcludedRoles, SuperUsers: input.SuperUsers, SuperGroups: input.SuperGroups}
	if input.apacheForwarding {
		options.UseForwardedIPAddress = true
		options.TrustedProxyAddresses = []string{"255.255.255.255", "128.101.101.101", "128.101.101.99"}
	}
	store, err := policystore.NewWithOptions(input.ServiceName, options)
	if err != nil {
		return nil, err
	}
	roles := model.RangerRoles{ServiceName: input.ServiceName}
	byRole := make(map[string]*model.Role)
	add := func(members map[string][]string, group bool) {
		for accessor, names := range members {
			for _, name := range names {
				role := byRole[name]
				if role == nil {
					role = &model.Role{Name: name}
					byRole[name] = role
				}
				member := model.RoleMember{Name: accessor, IsAdmin: true}
				if group {
					role.Groups = append(role.Groups, member)
				} else {
					role.Users = append(role.Users, member)
				}
			}
		}
	}
	add(input.UserRoles, false)
	add(input.GroupRoles, true)
	// The original JUnit passes roleRoles members to RangerRole's groups slot.
	add(input.RoleRoles, true)
	for _, name := range slices.Sorted(maps.Keys(byRole)) {
		roles.RangerRoles = append(roles.RangerRoles, *byRole[name])
	}
	roleData, err := json.Marshal(roles)
	if err != nil {
		return nil, err
	}
	empty, err := json.Marshal(model.ServiceTags{ServiceName: input.ServiceName})
	if err != nil {
		return nil, err
	}
	if input.ServiceTags != nil {
		empty = input.ServiceTags
	}
	if err = store.InstallDocuments(policystore.Documents{Policies: data, Roles: roleData, Tags: empty}); err != nil {
		return nil, err
	}
	hasTags := false
	return func(test scenario, kind int) (model.TransformResult, error) {
		req := test.Request
		tagSource, supplied := req.Context["TAGS"].(string)
		if supplied || hasTags {
			if err := installFixtureTags(store, input.ServiceName, req, tagSource); err != nil {
				return model.TransformResult{}, err
			}
			hasTags = supplied
			req.Context = maps.Clone(req.Context)
			delete(req.Context, "TAGS")
		}
		view := store.View().WithDelegatedRoles(req.UserRoles)
		req.UserRoles = nil
		if kind != 0 {
			return view.EvaluateTransform(req, kind)
		}
		result, err := view.Evaluate(req)
		return model.TransformResult{AccessResult: result}, err
	}, nil
}

func mapFixtureServiceType(doc map[string]json.RawMessage, source, target string) error {
	if raw := doc["policies"]; len(raw) > 0 {
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			return err
		}
		for _, row := range rows {
			if name := row["serviceType"]; len(name) > 0 {
				var value string
				if err := json.Unmarshal(name, &value); err != nil {
					return err
				}
				if value == source {
					row["serviceType"], _ = json.Marshal(target)
				}
			}
		}
		doc["policies"], _ = json.Marshal(rows)
	}
	if raw := doc["securityZones"]; len(raw) > 0 {
		var zones map[string]map[string]json.RawMessage
		if err := json.Unmarshal(raw, &zones); err != nil {
			return err
		}
		for _, zone := range zones {
			if err := mapFixtureServiceType(zone, source, target); err != nil {
				return err
			}
		}
		doc["securityZones"], _ = json.Marshal(zones)
	}
	return nil
}

func installFixtureTags(store *policystore.Store, service string, req model.AccessRequest, source string) error {
	doc, err := fixtureTagDocument(service, req, source)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return store.InstallDocuments(policystore.Documents{Tags: payload})
}

func fixtureTagDocument(service string, req model.AccessRequest, source string) (model.ServiceTags, error) {
	doc := model.ServiceTags{ServiceName: service}
	if source != "" {
		var tags []struct {
			model.Tag
			MatchType string
		}
		// The audit fixture uses Gson single-quoted strings for one tag type.
		// Limit this conversion to its literal shape so names remain intact.
		if name, ok := strings.CutPrefix(source, "[{'type':'"); ok {
			if name, ok = strings.CutSuffix(name, "'}]"); ok && !strings.ContainsAny(name, "'\\") {
				encoded, err := json.Marshal([]map[string]string{{"type": name}})
				if err != nil {
					return doc, err
				}
				source = string(encoded)
			}
		}
		if err := json.Unmarshal([]byte(source), &tags); err != nil {
			return doc, err
		}
		id := int64(1)
		resource := model.ServiceResource{ModelObject: model.ModelObject{ID: &id}, ResourceElements: map[string]model.PolicyResource{}}
		for k, v := range req.Resource.Elements {
			resource.ResourceElements[k] = model.PolicyResource{Values: []string{v}}
		}
		doc.ServiceResources = []model.ServiceResource{resource}
		doc.Tags = make(map[int64]model.Tag)
		doc.ResourceToTagIDs = make(model.TagIDMappings)
		for i, t := range tags {
			if t.MatchType != "" && t.MatchType != "SELF" {
				return doc, fmt.Errorf("test tag snapshot conversion does not support match type %s", t.MatchType)
			}
			tagID := int64(i + 1)
			doc.Tags[tagID] = t.Tag
			doc.ResourceToTagIDs[id] = append(doc.ResourceToTagIDs[id], tagID)
		}
	}
	return doc, nil
}
