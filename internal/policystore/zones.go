package policystore

import (
	"fmt"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/resourceacl"
	"github.com/mmarti42/port/internal/securityzone"
	"github.com/mmarti42/port/internal/snapshot"
	"github.com/mmarti42/port/internal/transformpolicy"
)

// zoneRepositories holds independent resource repositories sharing the same
// service definition and the appropriate subset of tag policies. The empty key
// is the default resource repository. It is immutable after compilation.
type zoneRepositories struct {
	hasJavaScriptRestrictions bool
	matcher                   *securityzone.Matcher
	repositories              map[string]*policyengine.RangerPolicyEngine
	transforms                map[string]*transformpolicy.Engine
	acls                      map[string]*resourceacl.Repository
	definitions               map[string]model.ServiceDef
}

// compileZoneRepositories is the installation hook for Store. The caller
// supplies the same service definition after consuming context enrichers and
// options. A tag policy can be compiled before tag assignments arrive.
func (s *Store) compileZoneRepositories(incoming model.ServiceDef, doc *snapshot.ServicePolicies, haveRoles bool, previous *zoneRepositories) (*zoneRepositories, error) {
	matcher, err := securityzone.New(incoming, doc.SecurityZones)
	if err != nil {
		return nil, err
	}
	zones := &zoneRepositories{matcher: matcher, repositories: make(map[string]*policyengine.RangerPolicyEngine), transforms: make(map[string]*transformpolicy.Engine), definitions: make(map[string]model.ServiceDef)}
	for _, zoneName := range append([]string{""}, matcher.Names()...) {
		def := incoming
		if previous != nil {
			if old, existed := previous.definitions[zoneName]; existed {
				def = old
			}
		}
		def.DisableCustomConditions = s.options.DisableCustomConditions
		def.RhinoLocale = s.rhinoLocale
		zones.definitions[zoneName] = def
		resourcePolicies := doc.Policies
		if zoneName != "" {
			resourcePolicies = doc.SecurityZones[zoneName].Policies
		}
		policies := make([]model.Policy, 0, len(resourcePolicies))
		for _, policy := range resourcePolicies {
			if policy.IsEnabled != nil && !*policy.IsEnabled {
				continue
			}
			if err := validatePolicy(policy, haveRoles, s.service, def); err != nil {
				return nil, fmt.Errorf("zone %q policy %d: %w", zoneName, policy.ID, err)
			}
			compiled := policy.Policy
			// Repository membership determines resource policy zone scope.
			compiled.ZoneName = ""
			policies = append(policies, compiled)
		}
		var engine *policyengine.RangerPolicyEngine
		var transforms *transformpolicy.Engine
		if doc.TagPolicies == nil {
			engine, err = policyengine.New(def, policies, nil, nil)
			if err == nil {
				transforms, err = transformpolicy.New(def, policies, nil, nil)
			}
		} else {
			tagZone := ""
			if matcher.HasTagService(zoneName) {
				tagZone = zoneName
			}
			var tagPolicies []model.Policy
			for _, policy := range doc.TagPolicies.Policies {
				if (policy.IsEnabled != nil && !*policy.IsEnabled) || policy.ZoneName != tagZone {
					continue
				}
				selected, keep := policyengine.NormalizeTagPolicy(policy.Policy, def.Name)
				if !keep {
					continue
				}
				validated := policy
				validated.Policy = selected
				if err := validatePolicy(validated, haveRoles, doc.TagPolicies.ServiceName, doc.TagPolicies.ServiceDef.ServiceDef); err != nil {
					return nil, fmt.Errorf("zone %q tag policy %d: %w", zoneName, policy.ID, err)
				}
				original := policy.Policy
				original.ZoneName = ""
				tagPolicies = append(tagPolicies, original)
			}
			engine, err = policyengine.NewWithTags(def, policies, nil, nil, doc.TagPolicies.ServiceDef.ServiceDef, tagPolicies)
			if err == nil {
				transforms, err = transformpolicy.NewWithTags(def, policies, nil, nil, doc.TagPolicies.ServiceDef.ServiceDef, tagPolicies)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("zone %q: %w", zoneName, err)
		}
		zones.repositories[zoneName] = engine
		zones.transforms[zoneName] = transforms
		zones.hasJavaScriptRestrictions = zones.hasJavaScriptRestrictions || engine.HasJavaScriptRestrictions() || transforms.HasJavaScriptRestrictions()
	}
	return zones, nil
}

// Ranger has one tag repository. Every zone without an associated tag service
// uses the same default tag evaluators, including their lazy permission state.
// Resource evaluators are private to each zone. On a full load all references
// originate in this new generation; on a delta unchanged individuals survive.
func (z *zoneRepositories) connectEvaluators(previous *zoneRepositories, changes *snapshot.PolicyChanges) {
	for _, name := range append([]string{""}, z.matcher.Names()...) {
		var resource, tag *policyengine.RangerPolicyEngine
		var typedResource, typedTag *transformpolicy.Engine
		var aclResource, aclTag *resourceacl.Repository
		var changedResources, changedTags map[int64]bool
		if previous != nil {
			resource, typedResource = previous.repositories[name], previous.transforms[name]
			aclResource = previous.acls[name]
			changedResources = changes.Resources[name]
			if name == "" || (z.matcher.HasTagService(name) && previous.matcher.HasTagService(name)) {
				tag, typedTag = previous.repositories[name], previous.transforms[name]
				aclTag = previous.acls[name]
				changedTags = changes.Tags
			}
		}
		if name != "" && !z.matcher.HasTagService(name) {
			// The default lists above already contain the new tag evaluators
			// for touched IDs. Share those too.
			tag, typedTag = z.repositories[""], z.transforms[""]
			aclTag = z.acls[""]
		}
		z.repositories[name].InheritEvaluators(resource, tag, changedResources, changedTags)
		z.transforms[name].InheritEvaluators(typedResource, typedTag, changedResources, changedTags)
		z.acls[name].InheritEvaluators(aclResource, aclTag, changedResources, changedTags)
	}
}

// evaluateTransform uses exactly the same zone dispatch as ACCESS. The typed
// engine performs policy-priority ordering inside the selected resource and
// tag repositories. Tags come from the caller's already prepared request.
func (z *zoneRepositories) evaluateTransform(request model.AccessRequest, kind int) (model.TransformResult, string, error) {
	if kind != model.DataMask && kind != model.RowFilter {
		return model.TransformResult{}, "", fmt.Errorf("unsupported transform policy type %d", kind)
	}
	selection, err := z.matcher.Plan(request)
	if err != nil {
		return model.TransformResult{}, "", err
	}
	if denied, zone, blocked, err := z.disabledJavaScriptResult(request, selection); err != nil || blocked {
		return model.TransformResult{AccessResult: denied}, zone, err
	}
	var result model.TransformResult
	request.ResourceZones = selection.Matched
	var selected string
	for _, zone := range selection.Primary {
		result, err = z.transforms[zone].EvaluateWithTags(request, kind, request.Tags)
		if err != nil {
			return model.TransformResult{}, "", err
		}
		selected = zone
		if result.IsAllowed || result.Reason != "" {
			return result, zone, nil
		}
	}
	for _, zone := range selection.Fallback {
		fallback, err := z.transforms[zone].EvaluateWithTags(request, kind, request.Tags)
		if err != nil {
			return model.TransformResult{}, "", err
		}
		if fallback.IsAllowed || fallback.Reason != "" {
			return fallback, zone, nil
		}
	}
	return result, selected, nil
}

// evaluate returns the selected repository name as well as its ordinary Ranger
// result. Callers perform global audit mode/filter processing afterwards, just
// as for a non-zoned engine. A failed evaluation never returns a permit result.
func (z *zoneRepositories) evaluate(request model.AccessRequest, tags []model.TagForEval) (model.AccessResult, string, error) {
	request.Tags = tags
	selection, err := z.matcher.Plan(request)
	if err != nil {
		return model.AccessResult{}, "", err
	}
	if denied, zone, blocked, err := z.disabledJavaScriptResult(request, selection); err != nil || blocked {
		return denied, zone, err
	}
	var result model.AccessResult
	request.ResourceZones = selection.Matched
	var selected string
	for _, zone := range selection.Primary {
		result, err = z.repositories[zone].EvaluateWithTags(request, tags)
		if err != nil {
			return model.AccessResult{}, "", err
		}
		selected = zone
		if result.IsAllowed || result.Reason != "" {
			return result, selected, nil
		}
	}
	for _, zone := range selection.Fallback {
		fallback, err := z.repositories[zone].EvaluateWithTags(request, tags)
		if err != nil {
			return model.AccessResult{}, "", err
		}
		if fallback.IsAllowed || fallback.Reason != "" {
			return fallback, zone, nil
		}
	}
	return result, selected, nil
}
