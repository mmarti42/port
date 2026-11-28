// Package policyengine ports the single-resource ACCESS path of RangerPolicyEngineImpl.
package policyengine

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
)

// RangerPolicyEngine owns the compiled resource policies for one service.
type RangerPolicyEngine struct {
	policies            []*policyevaluator.RangerDefaultPolicyEvaluator
	tagPolicies         []*policyevaluator.RangerDefaultPolicyEvaluator
	evalPolicies        []*policyevaluator.RangerDefaultPolicyEvaluator
	evalTagPolicies     []*policyevaluator.RangerDefaultPolicyEvaluator
	hasTagRepository    bool
	hasResourcePolicies bool
	schema              *policyevaluator.ServiceSchema
	roles               model.RoleMappings
}

func New(def model.ServiceDef, policies []model.Policy, userRoles, groupRoles map[string][]string) (*RangerPolicyEngine, error) {
	schema, err := policyevaluator.NewServiceSchema(def)
	if err != nil {
		return nil, err
	}
	engine := &RangerPolicyEngine{schema: schema, roles: model.NewRoleMappings(userRoles, groupRoles), hasResourcePolicies: len(policies) > 0}
	for _, policy := range policies {
		switch policy.PolicyType {
		case model.DataMask, model.RowFilter:
			continue
		case 0:
		default:
			return nil, fmt.Errorf("unsupported policy type %d", policy.PolicyType)
		}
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
	engine.indexEvalPolicies()
	return engine, nil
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
	request = e.roles.Resolve(request)
	request.Tags = tags
	request.CurrentTag = nil
	var anyAccess *anyAccessState
	required, err := request.RequestedAccess(e.schema.AccessTypes())
	if err != nil {
		return model.AccessResult{}, err
	}
	if len(required.Types) > 0 && (request.IsAny() || len(required.Types) > 1 || required.Types[0] != request.AccessType || len(required.Groups) > 0 || len(required.IgnoreUnlessDenied) > 0) {
		anyAccess = &anyAccessState{required: required, decisions: map[string]accessDecision{}}
	}
	at := time.Now()
	if request.AccessTime != nil {
		at = request.AccessTime.Time
	}
	request.AccessTime = &model.AccessTime{Time: at}
	if denied, blocked, err := e.DisabledEvalResult(request, tags); err != nil {
		return model.AccessResult{}, err
	} else if blocked {
		return denied, nil
	}
	result, winningPriority, err := e.evaluateTags(&request, anyAccess, at)
	if err != nil {
		return model.AccessResult{}, err
	}
	if result.Reason == policyevaluator.ErrEvalDisabled.Error() {
		return result, nil
	}
	if !e.hasResourcePolicies {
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
			if errors.Is(err, policyevaluator.ErrEvalDisabled) {
				return policy.EvalDenied(), nil
			}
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
			if errors.Is(err, policyevaluator.ErrEvalDisabled) {
				return policy.EvalDenied(), nil
			}
			return model.AccessResult{}, err
		}
		applyDecision(&result, &winningPriority, policy, out, anyAccess != nil)
	}
	// With a non-empty resource repository and fallback disabled, an
	// unmatched request becomes a determined denial with policy ID -1.
	result.IsAccessDetermined = result.IsAccessDetermined || result.IsAllowed || deniedByTag || !request.FallbackSupported
	return result, nil
}

func evaluateItemAccess(p *policyevaluator.RangerDefaultPolicyEvaluator, r model.AccessRequest, match policyevaluator.MatchType, anyAccess *anyAccessState) (accessDecision, error) {
	if anyAccess != nil {
		return anyAccess.evaluate(p, r, match)
	}
	if !p.HasMatchableItem(r, nil) {
		return accessDecision{}, nil
	}
	d, err := decideAccess(p, r, match)
	return accessDecision{d, p}, err
}

func applyDecision(result *model.AccessResult, priority *int, p *policyevaluator.RangerDefaultPolicyEvaluator, out accessDecision, composite bool) {
	if out.decision == policyevaluator.Deny || (out.decision == policyevaluator.Allow && (!result.IsAllowed || composite)) {
		result.IsAllowed = out.decision == policyevaluator.Allow
		if out.policy != nil {
			result.PolicyID, result.PolicyVersion = out.policy.Origin()
			*priority = out.policy.Priority
		} else {
			result.PolicyID, result.PolicyVersion = -1, nil
			*priority = 0
		}
	}
	if out.decision == policyevaluator.Deny || (result.IsAllowed && !p.HasDeny) {
		result.IsAccessDetermined = true
	}
}
