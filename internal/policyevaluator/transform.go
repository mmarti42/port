package policyevaluator

import (
	"cmp"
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

// A transform contains only SQL text after policy compilation.
type transformOutput struct {
	maskType, maskCondition, maskValue, filter *string
}

func CompileTransform(p model.Policy, s *ServiceSchema) (*TransformPolicy, error) {
	return CompileTransformMarked(p, s, false)
}

func CompileTransformMarked(p model.Policy, s *ServiceSchema, blocked bool) (*TransformPolicy, error) {
	common, err := compilePolicy(p, s, blocked)
	if err != nil {
		return nil, err
	}
	if common.JavaScriptDisabled {
		p = quarantineScriptPolicy(p)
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
			out = &transformOutput{maskType: copyString(info.DataMaskType), maskCondition: copyString(info.ConditionExpr), maskValue: copyString(info.ValueExpr)}
		}
		if info := it.RowFilterInfo; p.PolicyType == model.RowFilter && info != nil && info.FilterExpr != nil {
			out = &transformOutput{}
			filter := ExpandRowFilter(*info.FilterExpr)
			out.filter = &filter
		}
		e.outputs = append(e.outputs, out)
	}
	e.members, err = compileItems(items, s)
	if err != nil {
		return nil, err
	}
	common.registerItems(e.members)
	common.scriptItems = append(common.scriptItems, e.members...)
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
	if e.JavaScriptDisabled {
		matched, err := e.MatchesDisabledJavaScript(r)
		if matched {
			return &model.TransformResult{AccessResult: e.JavaScriptDenied()}, err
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
			res := &model.TransformResult{MaskType: copyString(src.maskType), MaskCondition: copyString(src.maskCondition), MaskValue: copyString(src.maskValue), FilterExpr: copyString(src.filter)}
			res.IsAllowed, res.IsAccessDetermined = true, true
			res.PolicyID, res.PolicyVersion = e.Origin()
			return res, nil
		}
	}
	return nil, nil
}
