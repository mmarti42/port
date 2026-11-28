package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/policystore"
)

func loadApacheTagFile(input *suite, directory string) error {
	if input.TagPolicyInfo == nil {
		return nil
	}
	for _, spec := range input.TagPolicyInfo.ServiceDef.ContextEnrichers {
		var def struct {
			EnricherOptions struct{ ServiceTagsFileName, TagRetrieverClassName string }
		}
		if err := json.Unmarshal(spec, &def); err != nil {
			return err
		}
		path := def.EnricherOptions.ServiceTagsFileName
		if path == "" {
			continue
		}
		base := filepath.Base(path)
		if path != "/policyengine/"+base || def.EnricherOptions.TagRetrieverClassName != "org.apache.ranger.plugin.contextenricher.RangerFileBasedTagRetriever" {
			return fmt.Errorf("unsupported test tag source: %s", path)
		}
		data, err := os.ReadFile(filepath.Join(directory, base))
		if err != nil {
			return err
		}
		doc, err := model.ParseServiceTags(data)
		if err != nil {
			return err
		}
		// These original files are named cl1_hive while the JUnit service is
		// hivedev. Its file retriever loads the data directly. The production
		// Store requires the associated service name to match.
		doc.ServiceName = input.ServiceName
		input.ServiceTags, err = json.Marshal(doc)
		if err != nil {
			return err
		}
	}
	return nil
}

// Original TestPolicyEngine accepts plugin-local flags, role-to-member maps,
// and pre-enriched requests. Feed the same information through the production
// Store's service-config and full-document interfaces.
func apacheConfiguredEvaluator(data []byte, input suite) (replay, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	def := input.ServiceDef
	if def.Name == "hive" {
		// These stock fixtures never address the separate Hive URL/path
		// hierarchy. Keep the SQL database/table/column/udf trees.
		def.Resources = slices.DeleteFunc(slices.Clone(def.Resources), func(r model.ResourceDef) bool {
			return r.Matcher == "org.apache.ranger.plugin.resourcematcher.RangerPathResourceMatcher"
		})
	}
	def.Name = "greenplum"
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
	options := policystore.Options{AuditExcludeUsers: input.AuditExcludedUsers, AuditExcludeGroups: input.AuditExcludedGroups, AuditExcludeRoles: input.AuditExcludedRoles, SuperUsers: input.SuperUsers, SuperGroups: input.SuperGroups}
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
		if kind != 0 {
			return store.EvaluateTransform(req, kind)
		}
		result, err := store.Evaluate(req)
		return model.TransformResult{AccessResult: result}, err
	}, nil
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
