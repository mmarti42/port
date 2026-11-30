package resourceacl

import (
	"fmt"
	"slices"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/policyevaluator"
	"github.com/mmarti42/port/internal/transformpolicy"
)

type compiledPolicy struct {
	policy model.Policy
	eval   *policyevaluator.RangerDefaultPolicyEvaluator
	access ACLs
	tag    bool

	conditionsDisabled bool
	definition         *model.ServiceDef
	resolved           resolvedSummary
}

// Repository holds resource and tag policy summaries for a single security zone.
type Repository struct {
	policies [3][]*compiledPolicy
}

func New(def model.ServiceDef, policies []model.Policy, tagDef *model.ServiceDef, tagPolicies []model.Policy) (*Repository, error) {
	r := new(Repository)
	if tagDef != nil {
		tag, err := policyengine.NormalizeTagServiceDef(*tagDef, def.Name)
		if err != nil {
			return nil, err
		}
		if err := r.add(tag, tagPolicies, def.Name, tagDef); err != nil {
			return nil, err
		}
	}
	if err := r.add(def, policies, "", nil); err != nil {
		return nil, err
	}
	for kind := range r.policies {
		slices.SortStableFunc(r.policies[kind], func(a, b *compiledPolicy) int { return policyevaluator.Compare(a.eval, b.eval) })
	}
	return r, nil
}

func (r *Repository) add(def model.ServiceDef, policies []model.Policy, component string, tagDef *model.ServiceDef) error {
	var schemas [3]*policyevaluator.ServiceSchema
	for _, p := range policies {
		if p.IsEnabled != nil && !*p.IsEnabled {
			continue
		}
		blocked := false
		if tagDef != nil {
			var keep bool
			p, keep, blocked = policyengine.NormalizeTagPolicyWithJavaScript(p, component, *tagDef)
			if !keep {
				continue
			}
		}
		p.ZoneName = ""
		kind := p.PolicyType
		if kind < 0 || kind >= len(schemas) {
			return fmt.Errorf("policy %d has unsupported type %d", p.ID, kind)
		}
		if schemas[kind] == nil {
			selected := transformpolicy.DefinitionForPolicyType(def, kind)
			var err error
			if schemas[kind], err = policyevaluator.NewServiceSchema(selected); err != nil {
				return err
			}
		}
		compiled := &compiledPolicy{policy: p, tag: tagDef != nil, definition: &def, conditionsDisabled: def.DisableCustomConditions}
		var err error
		if kind == 0 {
			compiled.eval, err = policyevaluator.CompileMarked(p, schemas[kind], blocked)
		} else {
			var typed *policyevaluator.TransformPolicy
			typed, err = policyevaluator.CompileTransformMarked(p, schemas[kind], blocked)
			if err == nil {
				compiled.eval = typed.RangerDefaultPolicyEvaluator
			}
		}
		if err != nil {
			return fmt.Errorf("ACL policy %d: %w", p.ID, err)
		}
		compiled.access = compiled.summary(p)
		r.policies[kind] = append(r.policies[kind], compiled)
	}
	return nil
}

func (p *compiledPolicy) summary(policy model.Policy) ACLs {
	if p.eval.JavaScriptDisabled {
		return disabledJavaScriptSummary(policy, *p.definition, policyevaluator.ErrJavaScriptDisabled.Error())
	}
	if policy.PolicyType == 0 {
		return summarize(policy, *p.definition)
	}
	return ACLs{}
}

func (p *compiledPolicy) match(req model.AccessRequest) (matched, conditional bool, err error) {
	if !p.tag {
		return p.eval.ACLResourceMatch(req)
	}
	for i := range req.Tags {
		tag := &req.Tags[i]
		tagRequest := policyengine.TagRequest(req, tag)
		scope, err := p.eval.ResourceMatch(tagRequest)
		if err != nil {
			return false, false, err
		}
		if scope == policyevaluator.None {
			continue
		}
		conditional = conditional || tag.HasValidityPeriods
		switch tag.MatchType {
		case "", "SELF", "SELF_AND_ALL_DESCENDANTS", "ANCESTOR":
			matched = true
		case "DESCENDANT":
			matched = matched || req.ResourceMatchingScope == "SELF_OR_DESCENDANTS"
		}
	}
	return matched, conditional, nil
}

// GetResourceACLs returns the engine's raw conditional and final states.
// The two flags indicate whether the resource is a valid leaf in each typed
// hierarchy, as checked by RangerServiceDefHelper.isValidHierarchy.
func (r *Repository) GetResourceACLs(req model.AccessRequest, maskLeaf, filterLeaf bool) (ACLs, error) {
	return r.GetResourceACLsWithRoles(req, maskLeaf, filterLeaf, nil)
}

// GetResourceACLsWithRoles expands policy-item roles when an index is provided.
// The matching evaluator captures that index when first building its summary.
func (r *Repository) GetResourceACLsWithRoles(req model.AccessRequest, maskLeaf, filterLeaf bool, roles *model.RoleIndex) (ACLs, error) {
	result := emptyACLs()
	for kind, policies := range r.policies {
		if kind == model.DataMask && !maskLeaf || kind == model.RowFilter && !filterLeaf {
			continue
		}
		var lastPriority *int
		for _, candidate := range policies {
			if candidate.eval.JavaScriptDisabled && len(candidate.policy.ValiditySchedules) != 0 {
				at := time.Now()
				if req.AccessTime != nil {
					at = req.AccessTime.Time
				}
				if !candidate.eval.IsApplicable(at) {
					continue
				}
			}
			match, conditional, err := candidate.match(req)
			if err != nil {
				return ACLs{}, err
			}
			if !match {
				continue
			}
			p, access := candidate.forRoles(roles)
			if candidate.eval.JavaScriptDisabled {
				mergeACLs(result.Users, access.Users, *p, false)
				mergeACLs(result.Groups, access.Groups, *p, false)
				mergeACLs(result.Roles, access.Roles, *p, false)
				continue
			}
			conditional = conditional || (!candidate.conditionsDisabled && len(p.Conditions) > 0) || len(p.ValiditySchedules) > 0
			if kind == 0 {
				if lastPriority != nil && *lastPriority != p.PolicyPriority {
					result.finalize()
				}
				lastPriority = &p.PolicyPriority
				mergeACLs(result.Users, access.Users, *p, conditional)
				mergeACLs(result.Groups, access.Groups, *p, conditional)
				mergeACLs(result.Roles, access.Roles, *p, conditional)
			} else if kind == model.DataMask {
				for _, it := range p.DataMaskPolicyItems {
					result.DataMasks = append(result.DataMasks, transform(it, conditional))
				}
			} else {
				for _, it := range p.RowFilterPolicyItems {
					result.RowFilters = append(result.RowFilters, transform(it, conditional))
				}
			}
		}
		result.finalize()
	}
	return result, nil
}
