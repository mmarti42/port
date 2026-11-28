package policyengine

import (
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
)

type accessDecision struct {
	decision policyevaluator.Decision
	policy   *policyevaluator.RangerDefaultPolicyEvaluator
}

func decideAccess(p *policyevaluator.RangerDefaultPolicyEvaluator, r model.AccessRequest, match policyevaluator.MatchType) (policyevaluator.Decision, error) {
	decision, err := p.Decide(r)
	if decision == policyevaluator.Deny && match == policyevaluator.Descendant && r.IgnoreDescendantDeny() {
		return policyevaluator.NoMatch, err
	}
	return decision, err
}

// anyAccessState retains the result for each access across all policies. A
// group permits if any member permits; multiple groups must all be satisfied.
type anyAccessState struct {
	required  model.RequestedAccess
	decisions map[string]accessDecision
}

func (s *anyAccessState) evaluate(p *policyevaluator.RangerDefaultPolicyEvaluator, r model.AccessRequest, match policyevaluator.MatchType) (accessDecision, error) {
	outerType := r.AccessType
	if len(s.required.IgnoreUnlessDenied) > 0 && !p.HasMatchableItem(r, s.required.Types) {
		return accessDecision{}, nil
	}
	r.ScriptAccessType = &outerType
	for _, access := range s.required.Types {
		r.AccessType = access
		decision, err := decideAccess(p, r, match)
		if err != nil {
			return accessDecision{}, err
		}
		if decision == policyevaluator.NoMatch {
			continue
		}
		old, exists := s.decisions[access]
		if !exists || p.Priority > old.policy.Priority || p.Priority == old.policy.Priority && decision != old.decision && (decision == policyevaluator.Deny || s.required.Any) {
			s.decisions[access] = accessDecision{decision, p}
		}
		if s.required.Any && (r.IgnoreDescendantDeny() && decision == policyevaluator.Allow || !r.IgnoreDescendantDeny() && decision == policyevaluator.Deny) {
			break
		}
	}
	origin, allowed, decided := s.required.CompositeResult(func(key string) (bool, bool) {
		d, ok := s.decisions[key]
		return d.decision == policyevaluator.Allow, ok
	})
	if !decided {
		return accessDecision{}, nil
	}
	if origin == "" && allowed {
		return accessDecision{decision: policyevaluator.Allow}, nil
	}
	return s.decisions[origin], nil
}
