package policystore

import (
	"fmt"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/securityzone"
	"github.com/mmarti42/port/internal/snapshot"
	"github.com/mmarti42/port/internal/transformpolicy"
)

// zoneRepositories holds independent resource repositories sharing the same
// service definition and the appropriate subset of tag policies. The empty key
// is the default resource repository. It is immutable after compilation.
type zoneRepositories struct {
	matcher      *securityzone.Matcher
	repositories map[string]*policyengine.RangerPolicyEngine
	transforms   map[string]*transformpolicy.Engine
}

// compileZoneRepositories is the installation hook for Store. The caller
// supplies the same service definition after consuming context enrichers and
// options. needsTags tells the caller whether initial installation requires a
// physical ServiceTags snapshot. Publishing the resulting pointer remains one
// atomic generation update in Store.
func (s *Store) compileZoneRepositories(def model.ServiceDef, doc *snapshot.ServicePolicies, haveRoles bool) (*zoneRepositories, bool, error) {
	matcher, err := securityzone.New(def, doc.SecurityZones)
	if err != nil {
		return nil, false, err
	}
	zones := &zoneRepositories{matcher: matcher, repositories: make(map[string]*policyengine.RangerPolicyEngine), transforms: make(map[string]*transformpolicy.Engine)}
	var needsTags bool
	for _, zoneName := range append([]string{""}, matcher.Names()...) {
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
				return nil, false, fmt.Errorf("zone %q policy %d: %w", zoneName, policy.ID, err)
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
					return nil, false, fmt.Errorf("zone %q tag policy %d: %w", zoneName, policy.ID, err)
				}
				selected.ZoneName = ""
				tagPolicies = append(tagPolicies, selected)
			}
			needsTags = needsTags || len(tagPolicies) > 0
			engine, err = policyengine.NewWithTags(def, policies, nil, nil, doc.TagPolicies.ServiceDef.ServiceDef, tagPolicies)
			if err == nil {
				transforms, err = transformpolicy.NewWithTags(def, policies, nil, nil, doc.TagPolicies.ServiceDef.ServiceDef, tagPolicies)
			}
		}
		if err != nil {
			return nil, false, fmt.Errorf("zone %q: %w", zoneName, err)
		}
		zones.repositories[zoneName] = engine
		zones.transforms[zoneName] = transforms
	}
	return zones, needsTags, nil
}

// evaluateTransform uses exactly the same zone dispatch as ACCESS. The typed
// engine performs policy-priority ordering inside the selected resource and
// tag repositories. Tags come from the caller's already prepared request.
func (z *zoneRepositories) evaluateTransform(request model.AccessRequest, kind int) (model.TransformResult, string, error) {
	selection, err := z.matcher.Plan(request)
	if err != nil {
		return model.TransformResult{}, "", err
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
		if result.IsAllowed {
			return result, zone, nil
		}
	}
	for _, zone := range selection.Fallback {
		fallback, err := z.transforms[zone].EvaluateWithTags(request, kind, request.Tags)
		if err != nil {
			return model.TransformResult{}, "", err
		}
		if fallback.IsAllowed {
			return fallback, zone, nil
		}
	}
	return result, selected, nil
}

// evaluate returns the selected repository name as well as its ordinary Ranger
// result. Callers perform global audit mode/filter processing afterwards, just
// as for a non-zoned engine. A failed evaluation never returns a permit result.
func (z *zoneRepositories) evaluate(request model.AccessRequest, tags []model.TagForEval) (model.AccessResult, string, error) {
	selection, err := z.matcher.Plan(request)
	if err != nil {
		return model.AccessResult{}, "", err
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
		if result.IsAllowed {
			return result, selected, nil
		}
	}
	for _, zone := range selection.Fallback {
		fallback, err := z.repositories[zone].EvaluateWithTags(request, tags)
		if err != nil {
			return model.AccessResult{}, "", err
		}
		if fallback.IsAllowed {
			return fallback, zone, nil
		}
	}
	return result, selected, nil
}
