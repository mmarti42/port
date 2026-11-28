package policyengine

import (
	"encoding/json"
	"errors"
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
	rawTagDef := tagDef
	tagDef, err = NormalizeTagServiceDef(tagDef, def.Name)
	if err != nil {
		return nil, err
	}
	schema, err := policyevaluator.NewServiceSchema(tagDef)
	if err != nil {
		return nil, fmt.Errorf("tag service definition: %w", err)
	}
	for _, p := range tagPolicies {
		switch p.PolicyType {
		case model.DataMask, model.RowFilter:
			continue
		case 0:
		default:
			return nil, fmt.Errorf("unsupported tag policy type %d", p.PolicyType)
		}
		if p.IsEnabled != nil && !*p.IsEnabled {
			continue
		}
		p, keep, blocked := NormalizeTagPolicyWithEval(p, def.Name, rawTagDef)
		if !keep {
			continue
		}
		policy, err := policyevaluator.CompileMarked(p, schema, blocked)
		if err != nil {
			return nil, fmt.Errorf("tag policy %d (%s): %w", p.ID, p.Name, err)
		}
		e.tagPolicies = append(e.tagPolicies, policy)
	}
	slices.SortStableFunc(e.tagPolicies, policyevaluator.Compare)
	e.hasTagRepository = true
	e.indexEvalPolicies()
	return e, nil
}

// NormalizeTagServiceDef projects the tag service vocabulary onto one component.
func NormalizeTagServiceDef(def model.ServiceDef, component string) (model.ServiceDef, error) {
	if component == "" {
		return def, fmt.Errorf("tag policy evaluation needs a named component service type")
	}
	for _, raw := range def.ContextEnrichers {
		var spec struct{ Enricher string }
		if err := json.Unmarshal(raw, &spec); err != nil {
			return def, err
		}
		if spec.Enricher != "org.apache.ranger.plugin.contextenricher.RangerTagEnricher" {
			return def, fmt.Errorf("unsupported tag context enricher %q", spec.Enricher)
		}
	}
	def.ContextEnrichers = nil
	def.AccessTypes = componentAccessTypes(def.AccessTypes, component)
	def.MarkerAccessTypes = componentAccessTypes(def.MarkerAccessTypes, component)
	typed := func(src *model.TransformDef) *model.TransformDef {
		if src == nil {
			return nil
		}
		out := *src
		out.AccessTypes = componentAccessTypes(src.AccessTypes, component)
		return &out
	}
	def.DataMaskDef, def.RowFilterDef = typed(def.DataMaskDef), typed(def.RowFilterDef)
	return def, nil
}

// NormalizeTagPolicy applies RangerPolicyRepository's component prefix pruning
// without modifying the input. The result flag keeps audit-only policies.
func NormalizeTagPolicy(p model.Policy, component string) (model.Policy, bool) {
	p.PolicyItems = componentItems(p.PolicyItems, component)
	p.DenyPolicyItems = componentItems(p.DenyPolicyItems, component)
	p.AllowExceptions = componentItems(p.AllowExceptions, component)
	p.DenyExceptions = componentItems(p.DenyExceptions, component)
	p.DataMaskPolicyItems = componentTransforms(p.DataMaskPolicyItems, component)
	p.RowFilterPolicyItems = componentTransforms(p.RowFilterPolicyItems, component)
	keep := p.IsAuditEnabled == nil || *p.IsAuditEnabled || len(p.PolicyItems)+len(p.DenyPolicyItems)+len(p.AllowExceptions)+len(p.DenyExceptions)+len(p.DataMaskPolicyItems)+len(p.RowFilterPolicyItems) > 0
	return p, keep
}

// NormalizeTagPolicyWithEval retains the whole-policy restriction before
// component pruning can remove the item containing the disabled construct.
func NormalizeTagPolicyWithEval(p model.Policy, component string, def model.ServiceDef) (model.Policy, bool, bool) {
	blocked := policyevaluator.PolicyUsesDisabledEval(p, def)
	p, keep := NormalizeTagPolicy(p, component)
	return p, keep, blocked
}

func componentTransforms(items []model.TransformItem, component string) []model.TransformItem {
	var result []model.TransformItem
	for _, it := range items {
		access, ok := componentItem(it.PolicyItem, component)
		if !ok {
			continue
		}
		it.PolicyItem = access
		if it.DataMaskInfo != nil && it.DataMaskInfo.DataMaskType != nil {
			mask, ok := componentAccess(*it.DataMaskInfo.DataMaskType, component)
			if !ok {
				continue
			}
			info := *it.DataMaskInfo
			info.DataMaskType = &mask
			it.DataMaskInfo = &info
		}
		result = append(result, it)
	}
	return result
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
		seen := make(map[string]bool, len(t.ImpliedGrants))
		for _, grant := range t.ImpliedGrants {
			if name, ok := componentAccess(grant, component); ok && !seen[name] {
				seen[name] = true
				implied = append(implied, name)
			}
		}
		// ServiceDefUtil collects normalized implied grants in a default Java HashSet.
		model.JavaHashMapOrder(implied)
		t.ImpliedGrants = implied
		result = append(result, t)
	}
	return result
}

func componentItems(items []model.PolicyItem, component string) []model.PolicyItem {
	var result []model.PolicyItem
	for _, item := range items {
		if item, ok := componentItem(item, component); ok {
			result = append(result, item)
		}
	}
	return result
}

func componentItem(item model.PolicyItem, component string) (model.PolicyItem, bool) {
	var selected []model.PolicyItemAccess
	for _, a := range item.Accesses {
		if name, ok := componentAccess(a.Type, component); ok {
			a.Type = name
			selected = append(selected, a)
		}
	}
	if len(selected) == 0 && len(item.Accesses) > 0 && !item.DelegateAdmin {
		return item, false
	}
	item.Accesses = selected
	return item, true
}

func TagScope(r model.AccessRequest, t model.TagForEval) (policyevaluator.MatchType, error) {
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

// TagRequest mirrors RangerTagAccessRequest, including the original owner.
func TagRequest(r model.AccessRequest, t *model.TagForEval) model.AccessRequest {
	r.CurrentTag = t
	// The RangerTagAccessRequest constructor copies network identity and action;
	// cluster name/type from the underlying resource request are not copied.
	r.ClusterName, r.ClusterType = "", ""
	r.ClusterNameSpecified, r.ClusterTypeSpecified = false, false
	r.Resource = model.AccessResource{Elements: map[string]string{"tag": t.Type}, OwnerUser: r.Resource.OwnerUser}
	return r
}

func (e *RangerPolicyEngine) evaluateTags(r *model.AccessRequest, anyAccess *anyAccessState, at time.Time) (model.AccessResult, int, error) {
	result, priority := r.InitialResult()
	// RangerTagAccessRequest shares the original context, first while gathering
	// candidate evaluators and then while evaluating the selected policy/tag pairs.
	if e.hasTagRepository && len(r.Tags) > 0 {
		r.CurrentTag = &r.Tags[len(r.Tags)-1]
		r.ContextResource = e.schema.ResourceString(r.Resource)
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
			tagRequest := TagRequest(*r, t)
			candidate, err := p.ResourceMatch(tagRequest)
			if err != nil {
				if errors.Is(err, policyevaluator.ErrEvalDisabled) {
					return p.EvalDenied(), p.Priority, nil
				}
				return model.AccessResult{}, 0, err
			}
			if candidate == policyevaluator.None {
				continue
			}
			r.CurrentTag = t
			match, err := TagScope(*r, *t)
			if err != nil {
				return model.AccessResult{}, 0, err
			}
			if match == policyevaluator.None {
				continue
			}
			tagMatch, err := p.Applies(tagRequest)
			if err != nil {
				if errors.Is(err, policyevaluator.ErrEvalDisabled) {
					return p.EvalDenied(), p.Priority, nil
				}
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
				if errors.Is(err, policyevaluator.ErrEvalDisabled) {
					return p.EvalDenied(), p.Priority, nil
				}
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
