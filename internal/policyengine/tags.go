package policyengine

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
)

// NewWithTags installs immutable resource and tag policy repositories together.
func NewWithTags(def model.ServiceDef, policies []model.Policy, userRoles, groupRoles map[string][]string, tagDef model.ServiceDef, tagPolicies []model.Policy) (*RangerPolicyEngine, error) {
	e, err := New(def, policies, userRoles, groupRoles)
	if err != nil {
		return nil, err
	}
	if def.Name == "" {
		return nil, fmt.Errorf("tag policy evaluation needs a named component service type")
	}
	for _, raw := range tagDef.ContextEnrichers {
		var spec struct{ Enricher string }
		if err := json.Unmarshal(raw, &spec); err != nil {
			return nil, err
		}
		if spec.Enricher != "org.apache.ranger.plugin.contextenricher.RangerTagEnricher" {
			return nil, fmt.Errorf("unsupported tag context enricher %q", spec.Enricher)
		}
	}
	// EvaluateWithTags receives these results from the component tag enricher.
	tagDef.ContextEnrichers = nil
	tagDef.AccessTypes = componentAccessTypes(tagDef.AccessTypes, def.Name)
	schema, err := policyevaluator.NewServiceSchema(tagDef)
	if err != nil {
		return nil, fmt.Errorf("tag service definition: %w", err)
	}
	for _, p := range tagPolicies {
		if p.IsEnabled != nil && !*p.IsEnabled {
			continue
		}
		p, keep := NormalizeTagPolicy(p, def.Name)
		if !keep {
			continue
		}
		policy, err := policyevaluator.Compile(p, schema)
		if err != nil {
			return nil, fmt.Errorf("tag policy %d (%s): %w", p.ID, p.Name, err)
		}
		e.tagPolicies = append(e.tagPolicies, policy)
	}
	slices.SortStableFunc(e.tagPolicies, policyevaluator.Compare)
	e.hasTagRepository = true
	return e, nil
}

// NormalizeTagPolicy applies RangerPolicyRepository's component prefix pruning
// to ACCESS items without modifying the input. The result flag keeps audit-only policies.
func NormalizeTagPolicy(p model.Policy, component string) (model.Policy, bool) {
	p.PolicyItems = componentItems(p.PolicyItems, component)
	p.DenyPolicyItems = componentItems(p.DenyPolicyItems, component)
	p.AllowExceptions = componentItems(p.AllowExceptions, component)
	p.DenyExceptions = componentItems(p.DenyExceptions, component)
	keep := p.IsAuditEnabled == nil || *p.IsAuditEnabled || len(p.PolicyItems)+len(p.DenyPolicyItems)+len(p.AllowExceptions)+len(p.DenyExceptions) > 0
	return p, keep
}

func componentAccess(name, component string) (string, bool) {
	prefix, access, qualified := strings.Cut(name, ":")
	if !qualified {
		return name, true
	}
	return access, prefix == component
}

func componentAccessTypes(types []model.AccessTypeDef, component string) []model.AccessTypeDef {
	var result []model.AccessTypeDef
	for _, t := range types {
		name, ok := componentAccess(t.Name, component)
		if !ok {
			continue
		}
		t.Name = name
		var implied []string
		for _, grant := range t.ImpliedGrants {
			if name, ok := componentAccess(grant, component); ok {
				implied = append(implied, name)
			}
		}
		t.ImpliedGrants = implied
		result = append(result, t)
	}
	return result
}

func componentItems(items []model.PolicyItem, component string) []model.PolicyItem {
	var result []model.PolicyItem
	for _, item := range items {
		var selected []model.PolicyItemAccess
		for _, a := range item.Accesses {
			if name, ok := componentAccess(a.Type, component); ok {
				a.Type = name
				selected = append(selected, a)
			}
		}
		if len(selected) == 0 && len(item.Accesses) > 0 && !item.DelegateAdmin {
			continue
		}
		item.Accesses = selected
		result = append(result, item)
	}
	return result
}

func tagScope(r model.AccessRequest, t model.TagForEval) (policyevaluator.MatchType, error) {
	switch t.MatchType {
	case "", "SELF", "SELF_AND_ALL_DESCENDANTS", "ANCESTOR":
		// Ranger also applies tag policies inherited from ancestor resources.
		return policyevaluator.Self, nil
	case "DESCENDANT":
		if r.IsAny() || r.ResourceMatchingScope == "SELF_OR_DESCENDANTS" {
			return policyevaluator.Descendant, nil
		}
	case "NONE":
	default:
		return policyevaluator.None, fmt.Errorf("invalid tag match type %q", t.MatchType)
	}
	return policyevaluator.None, nil
}

func (e *RangerPolicyEngine) evaluateTags(r *model.AccessRequest, anyAccess *anyAccessState, at time.Time) (model.AccessResult, int, error) {
	result := model.AccessResult{PolicyID: -1}
	priority := 0
	// RangerTagAccessRequest shares the original context, first while gathering
	// candidate evaluators and then while evaluating the selected policy/tag pairs.
	if e.hasTagRepository && len(r.Tags) > 0 {
		r.CurrentTag = &r.Tags[len(r.Tags)-1]
	}
	for _, p := range e.tagPolicies {
		if !p.IsApplicable(at) {
			continue
		}
		for i := range r.Tags {
			if result.IsAccessDetermined && result.IsAudited {
				return result, priority, nil
			}
			t := &r.Tags[i]
			tagRequest := *r
			tagRequest.Resource = model.AccessResource{Elements: map[string]string{"tag": t.Type}, OwnerUser: r.Resource.OwnerUser}
			if p.ResourceMatch(tagRequest.Resource) == policyevaluator.None {
				continue
			}
			r.CurrentTag = t
			tagRequest.CurrentTag = t
			match, err := tagScope(*r, *t)
			if err != nil {
				return model.AccessResult{}, 0, err
			}
			if match == policyevaluator.None {
				continue
			}
			tagMatch, err := p.Applies(tagRequest)
			if err != nil {
				return model.AccessResult{}, 0, err
			}
			if tagMatch == policyevaluator.None {
				continue
			}
			result.IsAudited = result.IsAudited || p.Audit
			if result.IsAccessDetermined {
				continue
			}
			out, err := evaluateItemAccess(p, tagRequest, match, anyAccess)
			if err != nil {
				return model.AccessResult{}, 0, err
			}
			applyDecision(&result, &priority, p, out, anyAccess != nil)
		}
	}
	if result.IsAllowed {
		result.IsAccessDetermined = true
	}
	return result, priority, nil
}
