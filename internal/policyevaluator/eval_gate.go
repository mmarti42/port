package policyevaluator

import (
	"slices"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
)

// ErrJavaScriptDisabled is the authorization reason for a scoped script restriction.
var ErrJavaScriptDisabled = model.ErrJavaScriptDisabled

// PolicyUsesJavaScript examines executable JS sources, independently of the
// ordinary flag which skips custom conditions. SQL text is inspected only at
// Ranger's explicit request-expression fragments.
func PolicyUsesJavaScript(p model.Policy, def model.ServiceDef) bool {
	s := &ServiceSchema{resources: map[string]resourceDef{}, conditions: map[string]model.ConditionDef{}}
	for _, c := range def.PolicyConditions {
		s.conditions[c.Name] = c
	}
	for _, r := range def.Resources {
		v, ok := r.MatcherOptions["replaceReqExpressions"]
		s.resources[r.Name] = resourceDef{replaceExpressions: !ok || strings.EqualFold(v, "true")}
	}
	return policyUsesJavaScript(p, s)
}

func policyUsesJavaScript(p model.Policy, s *ServiceSchema) bool {
	conditions := func(values []model.Condition) bool {
		for _, c := range values {
			def := s.conditions[c.Type]
			switch def.Evaluator {
			case templateEvaluator:
				if model.JavaBlank(def.EvaluatorOptions["scriptTemplate"]) {
					continue
				}
			case scriptEvaluator:
			default:
				continue
			}
			for _, value := range c.Values {
				if !model.JavaBlank(value) {
					return true
				}
			}
		}
		return false
	}
	if conditions(p.Conditions) {
		return true
	}
	for _, set := range append([]map[string]model.PolicyResource{p.Resources}, p.AdditionalResources...) {
		for name, r := range set {
			if !s.resources[name].replaceExpressions {
				continue
			}
			for _, v := range r.Values {
				if expressionPattern.MatchString(v) {
					return true
				}
			}
		}
	}
	for _, list := range [][]model.PolicyItem{p.PolicyItems, p.DenyPolicyItems, p.AllowExceptions, p.DenyExceptions} {
		for _, item := range list {
			if conditions(item.Conditions) {
				return true
			}
		}
	}
	for _, list := range [][]model.TransformItem{p.DataMaskPolicyItems, p.RowFilterPolicyItems} {
		for _, item := range list {
			if conditions(item.Conditions) {
				return true
			}
			if info := item.DataMaskInfo; info != nil {
				for _, value := range []*string{info.ValueExpr, info.ConditionExpr} {
					if value != nil && expressionPattern.MatchString(*value) {
						return true
					}
				}
			}
			if info := item.RowFilterInfo; info != nil && info.FilterExpr != nil && expressionPattern.MatchString(ExpandRowFilter(*info.FilterExpr)) {
				return true
			}
		}
	}
	return false
}

// CompileMarked retains a marker found before component/tag projection.
func CompileMarked(p model.Policy, s *ServiceSchema, blocked bool) (*RangerDefaultPolicyEvaluator, error) {
	return compilePolicy(p, s, blocked)
}

// JavaScriptDenied identifies the actual scoped policy rather than a synthetic grant.
func (e *RangerDefaultPolicyEvaluator) JavaScriptDenied() model.AccessResult {
	id, version := e.Origin()
	return model.AccessResult{IsAccessDetermined: true, IsAllowed: false, IsAudited: e.Audit, PolicyID: id, PolicyVersion: version, Reason: ErrJavaScriptDisabled.Error()}
}

// MatchesDisabledJavaScript is a structural barrier. Exceptions cannot turn a
// quarantined policy into an alternative grant. Conditions are not executed.
func (e *RangerDefaultPolicyEvaluator) MatchesDisabledJavaScript(r model.AccessRequest) (bool, error) {
	if !e.JavaScriptDisabled {
		return false, nil
	}
	at := time.Now()
	if r.AccessTime != nil {
		at = r.AccessTime.Time
	}
	if !e.IsApplicable(at) {
		return false, nil
	}
	match, err := e.ResourceMatch(r)
	if err != nil {
		return false, err
	}
	if match == None || match == Descendant && !r.IsAny() && r.ResourceMatchingScope != "SELF_OR_DESCENDANTS" {
		return false, nil
	}
	if e.denyAllElse {
		return true, nil
	}
	wanted, err := r.RequestedAccess(e.scriptAccess)
	if err != nil {
		return false, err
	}
	accesses := append(slices.Clone(wanted.Types), wanted.IgnoreUnlessDenied...)
	for _, group := range wanted.Groups {
		accesses = append(accesses, group...)
	}
	for _, item := range e.scriptItems {
		if !item.hasSubject(r) {
			continue
		}
		if r.AccessType == "_admin" && item.delegateAdmin {
			return true, nil
		}
		for _, grant := range item.accesses {
			if !grant.allowed {
				continue
			}
			for _, access := range accesses {
				if strings.EqualFold(grant.name, access) {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func quarantineScriptPolicy(p model.Policy) model.Policy {
	p.Conditions = nil
	copyItems := func(src []model.PolicyItem) []model.PolicyItem {
		out := slices.Clone(src)
		for i := range out {
			out[i].Conditions = nil
		}
		return out
	}
	p.PolicyItems, p.DenyPolicyItems = copyItems(p.PolicyItems), copyItems(p.DenyPolicyItems)
	p.AllowExceptions, p.DenyExceptions = copyItems(p.AllowExceptions), copyItems(p.DenyExceptions)
	copyTransforms := func(src []model.TransformItem) []model.TransformItem {
		out := slices.Clone(src)
		for i := range out {
			out[i].Conditions = nil
			out[i].DataMaskInfo = nil
			out[i].RowFilterInfo = nil
		}
		return out
	}
	p.DataMaskPolicyItems, p.RowFilterPolicyItems = copyTransforms(p.DataMaskPolicyItems), copyTransforms(p.RowFilterPolicyItems)
	return p
}

// An unevaluated JS selector has unknown output. Only that dimension becomes
// unconstrained, including with wildCard=false. Static dimensions and literal
// exclusions retain their original matcher semantics.
func compileResourceSelector(def resourceDef, r model.PolicyResource) (ResourceMatcher, bool, error) {
	if !def.replaceExpressions || !slices.ContainsFunc(r.Values, expressionPattern.MatchString) {
		m, err := compileResource(def, r)
		return m, false, err
	}
	if !r.IsExcludes {
		return ResourceMatcher{any: true, parent: def.parent}, true, nil
	}
	static := slices.DeleteFunc(slices.Clone(r.Values), expressionPattern.MatchString)
	if len(static) == 0 {
		return ResourceMatcher{any: true, parent: def.parent}, true, nil
	}
	r.Values = static
	m, err := compileResource(def, r)
	return m, true, err
}
