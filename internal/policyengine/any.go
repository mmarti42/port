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

// anyAccessState follows evaluatePolicyItems and getCompositeAccessResult for
// _any. Ranger retains a separate result per access across policy evaluators.
type anyAccessState struct {
	accesses  []string
	decisions map[string]accessDecision
}

func (s *anyAccessState) evaluate(p *policyevaluator.RangerDefaultPolicyEvaluator, r model.AccessRequest, match policyevaluator.MatchType) (accessDecision, error) {
	// By default all service accesses form one OR group. When descendant deny
	// is honored Ranger instead requires all singleton access groups to allow.
	shortCircuit := policyevaluator.Allow
	if !r.IgnoreDescendantDeny() {
		shortCircuit = policyevaluator.Deny
	}
	for _, access := range s.accesses {
		r.AccessType = access
		decision, err := decideAccess(p, r, match)
		if err != nil {
			return accessDecision{}, err
		}
		if decision == policyevaluator.NoMatch {
			continue
		}
		old, found := s.decisions[access]
		if !found || p.Priority > old.policy.Priority || (p.Priority == old.policy.Priority && old.decision != decision) {
			s.decisions[access] = accessDecision{decision, p}
		}
		if decision == shortCircuit {
			break
		}
	}
	for _, access := range s.accesses {
		if d := s.decisions[access]; d.decision == shortCircuit {
			return d, nil
		}
	}
	if len(s.decisions) != 0 && len(s.decisions) == len(s.accesses) {
		return s.decisions[s.accesses[0]], nil
	}
	return accessDecision{}, nil
}
