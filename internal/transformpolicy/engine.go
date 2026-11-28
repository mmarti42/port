// Package transformpolicy evaluates Ranger's DATAMASK and ROWFILTER policy types.
package transformpolicy

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/policyevaluator"
)

type Engine struct {
	schema      *policyevaluator.ServiceSchema
	roles       model.RoleMappings
	hasPolicies bool
	policies    map[int][]*policyevaluator.TransformPolicy
	tagPolicies map[int][]*policyevaluator.TransformPolicy
}

func New(def model.ServiceDef, policies []model.Policy, userRoles, groupRoles map[string][]string) (*Engine, error) {
	base, err := policyevaluator.NewServiceSchema(def)
	if err != nil {
		return nil, err
	}
	e := &Engine{schema: base, roles: model.NewRoleMappings(userRoles, groupRoles), hasPolicies: len(policies) > 0, policies: map[int][]*policyevaluator.TransformPolicy{}}
	for _, kind := range []int{model.DataMask, model.RowFilter} {
		typedDef := def.DataMaskDef
		if kind == model.RowFilter {
			typedDef = def.RowFilterDef
		}
		var schema *policyevaluator.ServiceSchema
		for _, p := range policies {
			if p.PolicyType != kind || (p.IsEnabled != nil && !*p.IsEnabled) {
				continue
			}
			if schema == nil {
				if typedDef == nil || len(typedDef.Resources) == 0 {
					return nil, fmt.Errorf("policy %d has no corresponding resource definition for type %d", p.ID, kind)
				}
				schema, err = policyevaluator.NewServiceSchema(MergeServiceDef(def, *typedDef))
				if err != nil {
					return nil, fmt.Errorf("policy type %d: %w", kind, err)
				}
			}
			cp, err := policyevaluator.CompileTransform(p, schema)
			if err != nil {
				return nil, fmt.Errorf("policy %d (%s): %w", p.ID, p.Name, err)
			}
			e.policies[kind] = append(e.policies[kind], cp)
		}
		slices.SortStableFunc(e.policies[kind], policyevaluator.CompareTransform)
	}
	return e, nil
}

// MergeServiceDef implements the resource and access overlays of ServiceDefUtil.
func MergeServiceDef(base model.ServiceDef, spec model.TransformDef) model.ServiceDef {
	over := base
	over.Resources = nil
	for _, delta := range spec.Resources {
		resource := delta
		for _, r := range base.Resources {
			if r.Name != delta.Name {
				continue
			}
			resource = r
			resource.Mandatory = r.Mandatory || delta.Mandatory
			resource.IsValidLeaf = delta.IsValidLeaf
			if delta.Matcher != "" {
				resource.Matcher = delta.Matcher
			}
			if len(delta.MatcherOptions) > 0 {
				m := model.StringOptions{}
				maps.Copy(m, r.MatcherOptions)
				maps.Copy(m, delta.MatcherOptions)
				resource.MatcherOptions = m
			}
			if len(delta.AccessTypeRestrictions) > 0 {
				resource.AccessTypeRestrictions = delta.AccessTypeRestrictions
			}
			break
		}
		over.Resources = append(over.Resources, resource)
	}
	// Ranger's item evaluators use the component's full access vocabulary and
	// implied grants. The typed subset defines what the admin offers for new policies.
	return over
}

func (e *Engine) Evaluate(r model.AccessRequest, policyType int) (model.TransformResult, error) {
	return e.EvaluateWithTags(r, policyType, nil)
}

func (e *Engine) EvaluateWithTags(r model.AccessRequest, policyType int, tags []model.TagForEval) (model.TransformResult, error) {
	if policyType != model.DataMask && policyType != model.RowFilter {
		return model.TransformResult{}, fmt.Errorf("unsupported transform policy type %d", policyType)
	}
	if r.IsAny() {
		return model.TransformResult{}, fmt.Errorf("transform policies require one concrete access type")
	}
	if err := e.schema.ValidateRequest(r); err != nil {
		return model.TransformResult{}, err
	}
	r = e.roles.Resolve(r)
	r.AccessType = strings.ToLower(r.AccessType)
	at := time.Now()
	if r.AccessTime != nil {
		at = r.AccessTime.Time
	}
	r.AccessTime = &model.AccessTime{Time: at}
	r.Tags = tags
	r.CurrentTag = nil
	result, tagPriority, err := e.evaluateTags(&r, policyType, at)
	if err != nil {
		return model.TransformResult{}, err
	}
	if !e.hasPolicies {
		if e.tagPolicies == nil {
			result.IsAudited = true
		}
		return result, nil
	}
	tagSelected := result.IsAllowed
	final := false
	for _, p := range e.policies[policyType] {
		if !p.IsApplicable(at) {
			continue
		}
		match, err := p.Applies(r)
		if err != nil {
			return model.TransformResult{}, err
		}
		if match == policyevaluator.None {
			continue
		}
		if tagSelected && tagPriority >= p.Priority {
			final = true
		}
		result.IsAudited = result.IsAudited || p.Audit
		if !final {
			got, err := p.MatchItem(r)
			if err != nil {
				return model.TransformResult{}, err
			}
			if got != nil {
				got.IsAudited = result.IsAudited
				result = *got
			}
			if result.IsAllowed && !p.HasDeny {
				final = true
			}
		}
		if final && result.IsAudited {
			break
		}
	}
	result.IsAccessDetermined = true
	return result, nil
}

// NewWithTags compiles the typed component and tag repositories of the same snapshot.
func NewWithTags(def model.ServiceDef, policies []model.Policy, userRoles, groupRoles map[string][]string, tagDef model.ServiceDef, tagPolicies []model.Policy) (*Engine, error) {
	e, err := New(def, policies, userRoles, groupRoles)
	if err != nil {
		return nil, err
	}
	tagDef, err = policyengine.NormalizeTagServiceDef(tagDef, def.Name)
	if err != nil {
		return nil, err
	}
	var selected []model.Policy
	for _, p := range tagPolicies {
		if p, keep := policyengine.NormalizeTagPolicy(p, def.Name); keep {
			selected = append(selected, p)
		}
	}
	tagEngine, err := New(tagDef, selected, nil, nil)
	if err != nil {
		return nil, err
	}
	e.tagPolicies = tagEngine.policies
	return e, nil
}

func (e *Engine) evaluateTags(r *model.AccessRequest, kind int, at time.Time) (model.TransformResult, int, error) {
	result := model.TransformResult{AccessResult: model.AccessResult{PolicyID: -1}}
	priority := 0
	if e.tagPolicies != nil && len(r.Tags) > 0 {
		r.CurrentTag = &r.Tags[len(r.Tags)-1]
	}
	for _, p := range e.tagPolicies[kind] {
		if !p.IsApplicable(at) {
			continue
		}
		for i := range r.Tags {
			if result.IsAllowed && result.IsAudited {
				return result, priority, nil
			}
			tag := &r.Tags[i]
			tr := policyengine.TagRequest(*r, tag)
			candidate, err := p.ResourceMatch(tr)
			if err != nil {
				return model.TransformResult{}, 0, err
			}
			if candidate == policyevaluator.None {
				continue
			}
			r.CurrentTag = tag
			scope, err := policyengine.TagScope(*r, *tag)
			if err != nil {
				return model.TransformResult{}, 0, err
			}
			if scope == policyevaluator.None {
				continue
			}
			match, err := p.Applies(tr)
			if err != nil {
				return model.TransformResult{}, 0, err
			}
			if match == policyevaluator.None {
				continue
			}
			result.IsAudited = result.IsAudited || p.Audit
			if result.IsAllowed {
				continue
			}
			got, err := p.MatchItem(tr)
			if err != nil {
				return model.TransformResult{}, 0, err
			}
			if got != nil {
				got.IsAudited = result.IsAudited
				result = *got
				priority = p.Priority
			}
		}
	}
	return result, priority, nil
}
