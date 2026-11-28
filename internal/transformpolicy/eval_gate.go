package transformpolicy

import (
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/policyevaluator"
)

func (e *Engine) DisabledEvalResult(r model.AccessRequest, kind int, tags []model.TagForEval) (model.AccessResult, bool, error) {
	if !e.HasEvalRestrictions() {
		return model.AccessResult{}, false, nil
	}
	r = e.roles.Resolve(r)
	r.Tags = tags
	r.CurrentTag = nil
	for _, p := range e.evalPolicies[kind] {
		if ok, err := p.CheckDisabledEval(r); err != nil {
			return model.AccessResult{}, false, err
		} else if ok {
			return p.EvalDenied(), true, nil
		}
	}
	for _, p := range e.evalTagPolicies[kind] {
		for i := range tags {
			scope, err := policyengine.TagScope(r, tags[i])
			if err != nil {
				return model.AccessResult{}, false, err
			}
			if scope == policyevaluator.None {
				continue
			}
			if ok, err := p.CheckDisabledEval(policyengine.TagRequest(r, &tags[i])); err != nil {
				return model.AccessResult{}, false, err
			} else if ok {
				return p.EvalDenied(), true, nil
			}
		}
	}
	return model.AccessResult{}, false, nil
}

func (e *Engine) HasEvalRestrictions() bool {
	return len(e.evalPolicies[model.DataMask])+len(e.evalPolicies[model.RowFilter])+len(e.evalTagPolicies[model.DataMask])+len(e.evalTagPolicies[model.RowFilter]) > 0
}
func (e *Engine) indexEvalPolicies() {
	e.evalPolicies = map[int][]*policyevaluator.TransformPolicy{}
	e.evalTagPolicies = map[int][]*policyevaluator.TransformPolicy{}
	for kind, list := range e.policies {
		for _, p := range list {
			if p.EvalDisabled || p.EvalPotential {
				e.evalPolicies[kind] = append(e.evalPolicies[kind], p)
			}
		}
	}
	for kind, list := range e.tagPolicies {
		for _, p := range list {
			if p.EvalDisabled || p.EvalPotential {
				e.evalTagPolicies[kind] = append(e.evalTagPolicies[kind], p)
			}
		}
	}
}
