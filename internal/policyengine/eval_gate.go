package policyengine

import (
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
)

// DisabledEvalResult runs before priority, superuser and repository short
// circuits. A quarantined applicable policy cannot be bypassed by a grant.
func (e *RangerPolicyEngine) DisabledEvalResult(r model.AccessRequest, tags []model.TagForEval) (model.AccessResult, bool, error) {
	if !e.HasEvalRestrictions() {
		return model.AccessResult{}, false, nil
	}
	r = e.roles.Resolve(r)
	r.Tags = tags
	r.CurrentTag = nil
	for _, p := range e.evalPolicies {
		if ok, err := p.CheckDisabledEval(r); err != nil {
			return model.AccessResult{}, false, err
		} else if ok {
			return p.EvalDenied(), true, nil
		}
	}
	for _, p := range e.evalTagPolicies {
		for i := range tags {
			scope, err := TagScope(r, tags[i])
			if err != nil {
				return model.AccessResult{}, false, err
			}
			if scope == policyevaluator.None {
				continue
			}
			if ok, err := p.CheckDisabledEval(TagRequest(r, &tags[i])); err != nil {
				return model.AccessResult{}, false, err
			} else if ok {
				return p.EvalDenied(), true, nil
			}
		}
	}
	return model.AccessResult{}, false, nil
}

func (e *RangerPolicyEngine) HasEvalRestrictions() bool {
	return len(e.evalPolicies)+len(e.evalTagPolicies) > 0
}
func (e *RangerPolicyEngine) indexEvalPolicies() {
	e.evalPolicies = nil
	e.evalTagPolicies = nil
	for _, p := range e.policies {
		if p.EvalDisabled || p.EvalPotential {
			e.evalPolicies = append(e.evalPolicies, p)
		}
	}
	for _, p := range e.tagPolicies {
		if p.EvalDisabled || p.EvalPotential {
			e.evalTagPolicies = append(e.evalTagPolicies, p)
		}
	}
}
