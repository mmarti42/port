// Package transformpolicy evaluates Ranger's DATAMASK and ROWFILTER policy types.
package transformpolicy

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/policyevaluator"
)

type Engine struct {
	schema          *policyevaluator.ServiceSchema
	roles           model.RoleMappings
	hasPolicies     bool
	policies        map[int][]*policyevaluator.TransformPolicy
	tagPolicies     map[int][]*policyevaluator.TransformPolicy
	evalPolicies    map[int][]*policyevaluator.TransformPolicy
	evalTagPolicies map[int][]*policyevaluator.TransformPolicy
}

func New(def model.ServiceDef, policies []model.Policy, userRoles, groupRoles map[string][]string) (*Engine, error) {
	return newMarked(def, policies, userRoles, groupRoles, nil)
}

func newMarked(def model.ServiceDef, policies []model.Policy, userRoles, groupRoles map[string][]string, blocked map[int64]bool) (*Engine, error) {
	base, err := policyevaluator.NewServiceSchema(def)
	if err != nil {
		return nil, err
	}
	e := &Engine{schema: base, roles: model.NewRoleMappings(userRoles, groupRoles), hasPolicies: len(policies) > 0, policies: map[int][]*policyevaluator.TransformPolicy{}}
	for _, kind := range []int{model.DataMask, model.RowFilter} {
		var schema *policyevaluator.ServiceSchema
		for _, p := range policies {
			if p.PolicyType != kind || (p.IsEnabled != nil && !*p.IsEnabled) {
				continue
			}
			if schema == nil {
				schema, err = policyevaluator.NewServiceSchema(DefinitionForPolicyType(def, kind))
				if err != nil {
					return nil, fmt.Errorf("policy type %d: %w", kind, err)
				}
			}
			cp, err := policyevaluator.CompileTransformMarked(p, schema, blocked[p.ID] || policyevaluator.PolicyUsesDisabledEval(p, def))
			if err != nil {
				return nil, fmt.Errorf("policy %d (%s): %w", p.ID, p.Name, err)
			}
			e.policies[kind] = append(e.policies[kind], cp)
		}
		slices.SortStableFunc(e.policies[kind], policyevaluator.CompareTransform)
	}
	e.indexEvalPolicies()
	return e, nil
}

// DefinitionForPolicyType selects the resource hierarchy used to find policy
// candidates. A missing component typed definition has no matching resources.
func DefinitionForPolicyType(def model.ServiceDef, kind int) model.ServiceDef {
	// RangerPolicyRepository indexes tag candidates by the base tag resource
	// definition. A RangerTagAccessRequest supplies its match type directly,
	// even when the tag service has no mask/filter resource hierarchy.
	if def.Name == "tag" || kind != model.DataMask && kind != model.RowFilter {
		return def
	}
	spec := def.DataMaskDef
	if kind == model.RowFilter {
		spec = def.RowFilterDef
	}
	if spec == nil {
		def.Resources = nil
		return def
	}
	return MergeServiceDef(def, *spec)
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
	if err := e.schema.ValidateRequest(r); err != nil {
		return model.TransformResult{}, err
	}
	r = e.roles.Resolve(r)
	at := time.Now()
	if r.AccessTime != nil {
		at = r.AccessTime.Time
	}
	r.AccessTime = &model.AccessTime{Time: at}
	r.Tags = tags
	r.CurrentTag = nil
	if denied, blocked, err := e.DisabledEvalResult(r, policyType, tags); err != nil {
		return model.TransformResult{}, err
	} else if blocked {
		return model.TransformResult{AccessResult: denied}, nil
	}
	access, err := r.RequestedAccess(e.schema.AccessTypes())
	if err != nil {
		return model.TransformResult{}, err
	}
	var composite *transformAccess
	if len(access.Types) > 0 && (r.IsAny() || len(access.Types) > 1 || access.Types[0] != r.AccessType || len(access.Groups) > 0 || len(access.IgnoreUnlessDenied) > 0) {
		composite = &transformAccess{requested: access, results: map[string]transformDecision{}}
	}
	result, tagPriority, err := e.evaluateTags(&r, policyType, at, composite)
	if err != nil {
		return model.TransformResult{}, err
	}
	if result.Reason == policyevaluator.ErrEvalDisabled.Error() {
		return result, nil
	}
	if !e.hasPolicies {
		if e.tagPolicies == nil {
			result.IsAudited = true
		}
		return result, nil
	}
	tagSelected := result.IsAllowed || result.IsAccessDetermined && r.AccessType == model.SuperUserAccess
	final := false
	for _, p := range e.policies[policyType] {
		if !p.IsApplicable(at) {
			continue
		}
		match, err := p.Applies(r)
		if err != nil {
			if errors.Is(err, policyevaluator.ErrEvalDisabled) {
				return model.TransformResult{AccessResult: p.EvalDenied()}, nil
			}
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
			got, err := composite.matchItem(p, r)
			if err != nil {
				if errors.Is(err, policyevaluator.ErrEvalDisabled) {
					return model.TransformResult{AccessResult: p.EvalDenied()}, nil
				}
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
	result.IsAccessDetermined = result.IsAccessDetermined || result.IsAllowed || !r.FallbackSupported
	return result, nil
}

// NewWithTags compiles the typed component and tag repositories of the same snapshot.
func NewWithTags(def model.ServiceDef, policies []model.Policy, userRoles, groupRoles map[string][]string, tagDef model.ServiceDef, tagPolicies []model.Policy) (*Engine, error) {
	e, err := New(def, policies, userRoles, groupRoles)
	if err != nil {
		return nil, err
	}
	rawTagDef := tagDef
	tagDef, err = policyengine.NormalizeTagServiceDef(tagDef, def.Name)
	if err != nil {
		return nil, err
	}
	var selected []model.Policy
	blockedPolicies := map[int64]bool{}
	for _, p := range tagPolicies {
		if p, keep, blocked := policyengine.NormalizeTagPolicyWithEval(p, def.Name, rawTagDef); keep {
			selected = append(selected, p)
			blockedPolicies[p.ID] = blocked
		}
	}
	tagEngine, err := newMarked(tagDef, selected, nil, nil, blockedPolicies)
	if err != nil {
		return nil, err
	}
	e.tagPolicies = tagEngine.policies
	e.indexEvalPolicies()
	return e, nil
}

func (e *Engine) evaluateTags(r *model.AccessRequest, kind int, at time.Time, composite *transformAccess) (model.TransformResult, int, error) {
	initial, priority := r.InitialResult()
	result := model.TransformResult{AccessResult: initial}
	if e.tagPolicies != nil && len(r.Tags) > 0 {
		r.CurrentTag = &r.Tags[len(r.Tags)-1]
		r.ContextResource = e.schema.ResourceString(r.Resource)
	}
	type candidate struct {
		tag    *model.TagForEval
		policy *policyevaluator.TransformPolicy
	}
	var candidates []candidate
	for i := range r.Tags {
		tag := &r.Tags[i]
		tr := policyengine.TagRequest(*r, tag)
		for _, p := range e.tagPolicies[kind] {
			if !p.IsApplicable(at) {
				continue
			}
			match, err := p.ResourceMatch(tr)
			if err != nil {
				if errors.Is(err, policyevaluator.ErrEvalDisabled) {
					return model.TransformResult{AccessResult: p.EvalDenied()}, p.Priority, nil
				}
				return model.TransformResult{}, 0, err
			}
			if match != policyevaluator.None {
				candidates = append(candidates, candidate{tag, p})
			}
		}
	}
	slices.SortStableFunc(candidates, func(a, b candidate) int {
		if kind == model.DataMask {
			if v := cmp.Compare(tagMatchRank(a.tag.MatchType), tagMatchRank(b.tag.MatchType)); v != 0 {
				return v
			}
		}
		return policyevaluator.CompareTransform(a.policy, b.policy)
	})
	for _, c := range candidates {
		if result.IsAccessDetermined && result.IsAudited {
			break
		}
		p, tag := c.policy, c.tag
		r.CurrentTag = tag
		tr := policyengine.TagRequest(*r, tag)
		scope, err := policyengine.TagScope(*r, *tag)
		if err != nil {
			return model.TransformResult{}, 0, err
		}
		if scope == policyevaluator.None {
			continue
		}
		match, err := p.Applies(tr)
		if err != nil {
			if errors.Is(err, policyevaluator.ErrEvalDisabled) {
				return model.TransformResult{AccessResult: p.EvalDenied()}, p.Priority, nil
			}
			return model.TransformResult{}, 0, err
		}
		if match == policyevaluator.None {
			continue
		}
		result.IsAudited = result.IsAudited || p.Audit
		if result.IsAccessDetermined {
			continue
		}
		got, err := composite.matchItem(p, tr)
		if err != nil {
			if errors.Is(err, policyevaluator.ErrEvalDisabled) {
				return model.TransformResult{AccessResult: p.EvalDenied()}, p.Priority, nil
			}
			return model.TransformResult{}, 0, err
		}
		if got != nil {
			got.IsAudited = result.IsAudited
			result = *got
			priority = p.Priority
		}
	}
	return result, priority, nil
}

// RangerPolicyResourceMatcher.MatchTypeComparator ranks the tag's relationship
// to the requested resource before policy name or priority for DATAMASK.
func tagMatchRank(match string) int {
	switch match {
	case "SELF":
		return 0
	case "SELF_AND_ALL_DESCENDANTS":
		return 1
	case "ANCESTOR":
		return 2
	case "DESCENDANT":
		return 3
	case "NONE":
		return 4
	default:
		return 5
	}
}

type transformDecision struct {
	result   model.TransformResult
	priority int
}
type transformAccess struct {
	requested model.RequestedAccess
	results   map[string]transformDecision
}

func (s *transformAccess) matchItem(policy *policyevaluator.TransformPolicy, r model.AccessRequest) (*model.TransformResult, error) {
	if s == nil {
		if !policy.HasMatchableItem(r, nil) {
			return nil, nil
		}
		return policy.MatchItem(r)
	}
	if !policy.HasMatchableItem(r, s.requested.Types) {
		return nil, nil
	}
	outerType := r.AccessType
	r.ScriptAccessType = &outerType
	for _, access := range s.requested.Types {
		r.AccessType = access
		got, err := policy.MatchItem(r)
		if err != nil {
			return nil, err
		}
		if got == nil {
			continue
		}
		if old, ok := s.results[access]; !ok || policy.Priority > old.priority {
			s.results[access] = transformDecision{*got, policy.Priority}
		}
		if s.requested.Any && r.IgnoreDescendantDeny() {
			break
		}
	}
	origin, allowed, decided := s.requested.CompositeResult(func(name string) (bool, bool) { _, ok := s.results[name]; return ok, ok })
	if !decided || !allowed {
		return nil, nil
	}
	if origin == "" {
		return &model.TransformResult{AccessResult: model.AccessResult{IsAllowed: true, PolicyID: -1}}, nil
	}
	result := s.results[origin].result
	return &result, nil
}
