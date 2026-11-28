package policyevaluator

import (
	"cmp"
	"errors"
	"fmt"

	"github.com/mmarti42/port/internal/model"
)

// TransformPolicy evaluates the ordered items handled by
// RangerDefaultDataMaskPolicyItemEvaluator and RangerDefaultRowFilterPolicyItemEvaluator.
type TransformPolicy struct {
	*RangerDefaultPolicyEvaluator
	members items
	outputs []*transformOutput
}

type transformOutput struct {
	maskType                         *string
	maskCondition, maskValue, filter *expressionTemplate
}

func compileOptionalTemplate(v *string) (*expressionTemplate, error) {
	if v == nil {
		return nil, nil
	}
	t, err := compileTemplate(*v)
	return &t, err
}

func (out *transformOutput) resolve(r model.AccessRequest) (*model.TransformResult, error) {
	res := &model.TransformResult{MaskType: copyString(out.maskType)}
	for _, field := range []struct {
		template *expressionTemplate
		dest     **string
	}{
		{out.maskCondition, &res.MaskCondition}, {out.maskValue, &res.MaskValue}, {out.filter, &res.FilterExpr},
	} {
		if field.template == nil {
			continue
		}
		value, err := field.template.resolve(r)
		if err != nil {
			return nil, err
		}
		*field.dest = &value
	}
	return res, nil
}

func CompileTransform(p model.Policy, s *ServiceSchema) (*TransformPolicy, error) {
	return CompileTransformMarked(p, s, false)
}

func CompileTransformMarked(p model.Policy, s *ServiceSchema, blocked bool) (*TransformPolicy, error) {
	common, err := compilePolicy(p, s, blocked)
	if err != nil {
		return nil, err
	}
	if common.EvalDisabled {
		p = quarantineEvalPolicy(p)
	}
	var raw []model.TransformItem
	switch p.PolicyType {
	case model.DataMask:
		raw = p.DataMaskPolicyItems
	case model.RowFilter:
		raw = p.RowFilterPolicyItems
	default:
		return nil, fmt.Errorf("unsupported transform type %d", p.PolicyType)
	}
	e := &TransformPolicy{RangerDefaultPolicyEvaluator: common}
	items := make([]model.PolicyItem, 0, len(raw))
	for _, it := range raw {
		items = append(items, it.PolicyItem)
		var out *transformOutput
		if info := it.DataMaskInfo; p.PolicyType == model.DataMask && info != nil {
			out = &transformOutput{maskType: copyString(info.DataMaskType)}
			out.maskCondition, err = compileOptionalTemplate(info.ConditionExpr)
			if err == nil {
				out.maskValue, err = compileOptionalTemplate(info.ValueExpr)
			}
		}
		if info := it.RowFilterInfo; p.PolicyType == model.RowFilter && info != nil && info.FilterExpr != nil {
			out = &transformOutput{}
			filter := ExpandRowFilter(*info.FilterExpr)
			out.filter, err = compileOptionalTemplate(&filter)
		}
		if err != nil {
			return nil, fmt.Errorf("transform policy %d: %w", p.ID, err)
		}
		e.outputs = append(e.outputs, out)
	}
	e.members, err = compileItems(items, s)
	if err != nil {
		return nil, err
	}
	common.registerItems(e.members)
	common.evalItems = append(common.evalItems, e.members...)
	return e, nil
}

func copyString(v *string) *string {
	if v == nil {
		return nil
	}
	s := *v
	return &s
}

// CompareTransform follows RangerPolicyEvaluator.PolicyNameComparator. Equal
// priority uses the policy name, independently of the ACCESS evaluator score.
func CompareTransform(a, b *TransformPolicy) int {
	if a.Priority != b.Priority {
		return cmp.Compare(b.Priority, a.Priority)
	}
	if a.HasDeny != b.HasDeny {
		if a.HasDeny {
			return -1
		}
		return 1
	}
	return model.CompareJavaStrings(a.name, b.name)
}

func (e *TransformPolicy) MatchItem(r model.AccessRequest) (*model.TransformResult, error) {
	if e.EvalDisabled {
		matched, err := e.MatchesDisabledEval(r)
		if matched {
			return &model.TransformResult{AccessResult: e.EvalDenied()}, err
		}
		return nil, err
	}
	for i := range e.members {
		ok, err := e.members[i : i+1].match(r)
		if err != nil {
			return nil, err
		}
		if ok {
			src := e.outputs[i]
			if src == nil {
				return nil, nil
			}
			res, err := src.resolve(r)
			if err != nil {
				return nil, err
			}
			res.IsAllowed, res.IsAccessDetermined = true, true
			res.PolicyID, res.PolicyVersion = e.Origin()
			return res, nil
		}
	}
	return nil, nil
}

func (e *TransformPolicy) CheckDisabledEval(r model.AccessRequest) (bool, error) {
	if blocked, err := e.RangerDefaultPolicyEvaluator.CheckDisabledEval(r); err != nil || blocked {
		return blocked, err
	}
	if !e.EvalPotential {
		return false, nil
	}
	matched, err := e.evalScope(r)
	if err != nil || !matched {
		return false, err
	}
	match, err := e.ResourceMatch(r)
	if err != nil || match == None {
		return false, nil
	}
	for _, out := range e.outputs {
		if out != nil {
			if _, err := out.resolve(r); errors.Is(err, ErrEvalDisabled) {
				return true, nil
			}
		}
	}
	return false, nil
}
