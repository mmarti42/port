package policyevaluator

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
)

// PolicyUsesDisabledEval examines executable JS sources, independently of the
// ordinary flag which skips custom conditions. SQL text is inspected only at
// Ranger's explicit request-expression fragments.
func PolicyUsesDisabledEval(p model.Policy, def model.ServiceDef) bool {
	s := &ServiceSchema{resources: map[string]resourceDef{}, evalConditions: map[string]model.ConditionDef{}}
	for _, c := range def.PolicyConditions {
		s.evalConditions[c.Name] = c
	}
	for _, r := range def.Resources {
		v, ok := r.MatcherOptions["replaceReqExpressions"]
		s.resources[r.Name] = resourceDef{replaceExpressions: !ok || strings.EqualFold(v, "true")}
	}
	return policyUsesDisabledEval(p, s)
}

func policyUsesDisabledEval(p model.Policy, s *ServiceSchema) bool {
	return policyHasEval(p, s, UsesDisabledEval)
}

func policyHasEval(p model.Policy, s *ServiceSchema, detect func(string) bool) bool {
	templateHas := func(text string) bool {
		for _, source := range RequestExpressions(text) {
			if detect(source) {
				return true
			}
		}
		return false
	}
	conditions := func(values []model.Condition) bool {
		for _, c := range values {
			def := s.evalConditions[c.Type]
			if def.Evaluator != scriptEvaluator && def.Evaluator != templateEvaluator {
				continue
			}
			source, _ := ConditionScript(def, c.Values)
			if detect(source) {
				return true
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
				if templateHas(v) {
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
					if value != nil && templateHas(*value) {
						return true
					}
				}
			}
			if info := item.RowFilterInfo; info != nil && info.FilterExpr != nil && templateHas(ExpandRowFilter(*info.FilterExpr)) {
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

// EvalDenied identifies the actual scoped policy rather than a synthetic grant.
func (e *RangerDefaultPolicyEvaluator) EvalDenied() model.AccessResult {
	id, version := e.Origin()
	return model.AccessResult{IsAccessDetermined: true, IsAllowed: false, IsAudited: e.Audit, PolicyID: id, PolicyVersion: version, Reason: ErrEvalDisabled.Error()}
}

// MatchesDisabledEval is a structural barrier. Exceptions cannot turn a
// quarantined policy into an alternative grant. Conditions are not executed.
func (e *RangerDefaultPolicyEvaluator) MatchesDisabledEval(r model.AccessRequest) (bool, error) {
	if !e.EvalDisabled {
		return false, nil
	}
	return e.evalScope(r)
}

func (e *RangerDefaultPolicyEvaluator) evalScope(r model.AccessRequest) (bool, error) {
	at := time.Now()
	if r.AccessTime != nil {
		at = r.AccessTime.Time
	}
	if !e.IsApplicable(at) {
		return false, nil
	}
	match := None
	for _, set := range e.evalResources {
		got, err := set.matchType(r)
		if err != nil {
			return false, err
		}
		match = max(match, got)
		if match == Self {
			break
		}
	}
	if match == None || match == Descendant && !r.IsAny() && r.ResourceMatchingScope != "SELF_OR_DESCENDANTS" {
		return false, nil
	}
	if e.denyAllElse {
		return true, nil
	}
	wanted, err := r.RequestedAccess(e.evalAccess)
	if err != nil {
		return false, err
	}
	accesses := append(slices.Clone(wanted.Types), wanted.IgnoreUnlessDenied...)
	for _, group := range wanted.Groups {
		accesses = append(accesses, group...)
	}
	for _, item := range e.evalItems {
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

// ProbeDisabledEval executes only policies which can access the global object.
// Other JS errors are left to ordinary dispatch rather than becoming a denial.
func (e *RangerDefaultPolicyEvaluator) ProbeDisabledEval(r model.AccessRequest) (bool, error) {
	if !e.EvalPotential || e.EvalDisabled {
		return false, nil
	}
	inScope, err := e.evalScope(r)
	if err != nil || !inScope {
		return false, err
	}
	match, err := e.ResourceMatch(r)
	if errors.Is(err, ErrEvalDisabled) {
		return true, nil
	}
	if err != nil || match == None {
		return false, nil
	}
	for _, probe := range e.evalProbes {
		if _, err := probe.match(r); errors.Is(err, ErrEvalDisabled) {
			return true, nil
		}
	}
	return false, nil
}

func (e *RangerDefaultPolicyEvaluator) CheckDisabledEval(r model.AccessRequest) (bool, error) {
	if e.EvalDisabled {
		return e.MatchesDisabledEval(r)
	}
	return e.ProbeDisabledEval(r)
}

func compileEvalProbes(p model.Policy, s *ServiceSchema) ([]conditions, error) {
	// Skipped ordinary conditions cannot perform a runtime lookup. The static
	// whole-policy marker above still applies even when this flag is enabled.
	if s.disableCustomConditions {
		return nil, nil
	}
	probeSchema := *s
	probeSchema.conditions = s.evalConditions
	lists := [][]model.Condition{p.Conditions}
	for _, items := range [][]model.PolicyItem{p.PolicyItems, p.DenyPolicyItems, p.AllowExceptions, p.DenyExceptions} {
		for _, item := range items {
			lists = append(lists, item.Conditions)
		}
	}
	for _, items := range [][]model.TransformItem{p.DataMaskPolicyItems, p.RowFilterPolicyItems} {
		for _, item := range items {
			lists = append(lists, item.Conditions)
		}
	}
	var out []conditions
	for _, list := range lists {
		for _, condition := range list {
			def := s.evalConditions[condition.Type]
			if def.Evaluator != scriptEvaluator && def.Evaluator != templateEvaluator {
				continue
			}
			source, _ := ConditionScript(def, condition.Values)
			if !UsesPotentialDisabledEval(source) {
				continue
			}
			compiled, err := compileConditions([]model.Condition{condition}, &probeSchema)
			if err != nil {
				return nil, err
			}
			out = append(out, compiled)
		}
	}
	return out, nil
}

func quarantineEvalPolicy(p model.Policy) model.Policy {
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
func compileQuarantinedResource(def resourceDef, r model.PolicyResource) (ResourceMatcher, error) {
	if !def.replaceExpressions {
		return compileResource(def, r)
	}
	var static []string
	dynamic := false
	for _, value := range r.Values {
		if len(RequestExpressions(value)) > 0 {
			dynamic = true
		} else {
			static = append(static, value)
		}
	}
	if !dynamic {
		return compileResource(def, r)
	}
	if !r.IsExcludes || len(static) == 0 {
		return ResourceMatcher{any: true, parent: def.parent}, nil
	}
	r.Values = static
	return compileResource(def, r)
}
