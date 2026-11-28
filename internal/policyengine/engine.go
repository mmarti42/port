// Package policyengine ports the single-resource ACCESS path of RangerPolicyEngineImpl.
package policyengine

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
)

// RangerPolicyEngine owns the compiled resource policies for one service.
type RangerPolicyEngine struct {
	policies              []*policyevaluator.RangerDefaultPolicyEvaluator
	schema                *policyevaluator.ServiceSchema
	userRoles, groupRoles map[string][]string
}

func New(def model.ServiceDef, policies []model.Policy, userRoles, groupRoles map[string][]string) (*RangerPolicyEngine, error) {
	schema, err := policyevaluator.NewServiceSchema(def)
	if err != nil {
		return nil, err
	}
	engine := &RangerPolicyEngine{schema: schema, userRoles: cloneRoles(userRoles), groupRoles: cloneRoles(groupRoles)}
	for _, policy := range policies {
		if policy.IsEnabled != nil && !*policy.IsEnabled {
			continue
		}
		evaluator, err := policyevaluator.Compile(policy, schema)
		if err != nil {
			return nil, fmt.Errorf("policy %d (%s): %w", policy.ID, policy.Name, err)
		}
		engine.policies = append(engine.policies, evaluator)
	}
	slices.SortStableFunc(engine.policies, policyevaluator.Compare)
	return engine, nil
}

func cloneRoles(src map[string][]string) map[string][]string {
	out := make(map[string][]string, len(src))
	for member, roles := range src {
		out[member] = slices.Clone(roles)
	}
	return out
}

// Evaluate follows RangerPolicyEngineImpl.evaluatePoliciesForOneAccessTypeNoAudit
// with the default audit mode and no tag repository or fallback provider.
func (e *RangerPolicyEngine) Evaluate(request model.AccessRequest) (model.AccessResult, error) {
	if err := e.schema.ValidateRequest(request); err != nil {
		return model.AccessResult{}, err
	}
	if len(request.UserRoles) == 0 {
		// RangerAuthContext always includes roles assigned to the public group.
		request.UserRoles = slices.Clone(e.groupRoles["public"])
		if request.User != "" {
			request.UserRoles = append(request.UserRoles, e.userRoles[request.User]...)
		}
		for _, group := range request.UserGroups {
			request.UserRoles = append(request.UserRoles, e.groupRoles[group]...)
		}
	}
	request.AccessType = strings.ToLower(request.AccessType)
	result := model.AccessResult{PolicyID: -1}
	if len(e.policies) == 0 {
		// createAccessResult audits a request to an empty resource repository.
		result.IsAudited = true
		return result, nil
	}
	var winningPriority int
	var anyAccess *anyAccessState
	if request.IsAny() {
		anyAccess = &anyAccessState{accesses: e.schema.AccessTypes(), decisions: map[string]accessDecision{}}
	}
	at := time.Now()
	if request.AccessTime != nil {
		at = request.AccessTime.Time
	}
	for _, policy := range e.policies {
		if !policy.IsApplicable(at) {
			continue
		}
		if result.IsAllowed && policy.Priority < winningPriority {
			result.IsAccessDetermined = true
		}
		if result.IsAccessDetermined && result.IsAudited {
			break
		}
		match, err := policy.Applies(request)
		if err != nil {
			return model.AccessResult{}, err
		}
		if match == policyevaluator.None {
			continue
		}
		result.IsAudited = result.IsAudited || policy.Audit
		if result.IsAccessDetermined {
			continue
		}
		source := policy
		var decision policyevaluator.Decision
		if anyAccess != nil {
			var composite accessDecision
			composite, err = anyAccess.evaluate(policy, request, match)
			decision, source = composite.decision, composite.policy
		} else {
			decision, err = decideAccess(policy, request, match)
		}
		if err != nil {
			return model.AccessResult{}, err
		}
		if decision == policyevaluator.Deny || (decision == policyevaluator.Allow && (!result.IsAllowed || anyAccess != nil)) {
			result.IsAllowed = decision == policyevaluator.Allow
			result.PolicyID, result.PolicyVersion = source.Origin()
			winningPriority = source.Priority
		}
		if decision == policyevaluator.Deny || (result.IsAllowed && !policy.HasDeny) {
			result.IsAccessDetermined = true
		}
	}
	// With a non-empty resource repository and fallback disabled, an
	// unmatched request becomes a determined denial with policy ID -1.
	result.IsAccessDetermined = true
	return result, nil
}
