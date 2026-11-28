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
	tagPolicies           []*policyevaluator.RangerDefaultPolicyEvaluator
	hasTagRepository      bool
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
// with the default audit mode and no fallback provider.
func (e *RangerPolicyEngine) Evaluate(request model.AccessRequest) (model.AccessResult, error) {
	return e.EvaluateWithTags(request, nil)
}

// EvaluateWithTags receives the effective resource tags from RangerTagEnricher.
func (e *RangerPolicyEngine) EvaluateWithTags(request model.AccessRequest, tags []model.TagForEval) (model.AccessResult, error) {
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
	request.Tags = tags
	request.CurrentTag = nil
	var anyAccess *anyAccessState
	if request.IsAny() {
		anyAccess = &anyAccessState{accesses: e.schema.AccessTypes(), decisions: map[string]accessDecision{}}
	}
	at := time.Now()
	if request.AccessTime != nil {
		at = request.AccessTime.Time
	}
	request.AccessTime = &model.AccessTime{Time: at}
	result, winningPriority, err := e.evaluateTags(&request, anyAccess, at)
	if err != nil {
		return model.AccessResult{}, err
	}
	if len(e.policies) == 0 {
		if !e.hasTagRepository {
			result.IsAudited = true
		}
		return result, nil
	}
	deniedByTag := result.IsAccessDetermined && !result.IsAllowed
	result.IsAccessDetermined = false
	for _, policy := range e.policies {
		if !policy.IsApplicable(at) {
			continue
		}
		if (deniedByTag && policy.Priority <= winningPriority) || (result.IsAllowed && policy.Priority < winningPriority) {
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
		out, err := evaluateItemAccess(policy, request, match, anyAccess)
		if err != nil {
			return model.AccessResult{}, err
		}
		applyDecision(&result, &winningPriority, policy, out, anyAccess != nil)
	}
	// With a non-empty resource repository and fallback disabled, an
	// unmatched request becomes a determined denial with policy ID -1.
	result.IsAccessDetermined = true
	return result, nil
}

func evaluateItemAccess(p *policyevaluator.RangerDefaultPolicyEvaluator, r model.AccessRequest, match policyevaluator.MatchType, anyAccess *anyAccessState) (accessDecision, error) {
	if anyAccess != nil {
		return anyAccess.evaluate(p, r, match)
	}
	d, err := decideAccess(p, r, match)
	return accessDecision{d, p}, err
}

func applyDecision(result *model.AccessResult, priority *int, p *policyevaluator.RangerDefaultPolicyEvaluator, out accessDecision, composite bool) {
	if out.decision == policyevaluator.Deny || (out.decision == policyevaluator.Allow && (!result.IsAllowed || composite)) {
		result.IsAllowed = out.decision == policyevaluator.Allow
		result.PolicyID, result.PolicyVersion = out.policy.Origin()
		*priority = out.policy.Priority
	}
	if out.decision == policyevaluator.Deny || (result.IsAllowed && !p.HasDeny) {
		result.IsAccessDetermined = true
	}
}
