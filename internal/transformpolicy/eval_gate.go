package transformpolicy

import (
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/policyevaluator"
)

func (e *Engine) DisabledJavaScriptResult(r model.AccessRequest, kind int, tags []model.TagForEval) (model.AccessResult, bool, error) {
	if !e.HasJavaScriptRestrictions() {
		return model.AccessResult{}, false, nil
	}
	r = e.roles.Resolve(r)
	r.Tags = tags
	r.CurrentTag = nil
	for _, p := range e.scriptPolicies[kind] {
		if ok, err := p.MatchesDisabledJavaScript(r); err != nil {
			return model.AccessResult{}, false, err
		} else if ok {
			return p.JavaScriptDenied(), true, nil
		}
	}
	for _, p := range e.scriptTagPolicies[kind] {
		for i := range tags {
			scope, err := policyengine.TagScope(r, tags[i])
			if err != nil {
				return model.AccessResult{}, false, err
			}
			if scope == policyevaluator.None {
				continue
			}
			if ok, err := p.MatchesDisabledJavaScript(policyengine.TagRequest(r, &tags[i])); err != nil {
				return model.AccessResult{}, false, err
			} else if ok {
				return p.JavaScriptDenied(), true, nil
			}
		}
	}
	return model.AccessResult{}, false, nil
}

func (e *Engine) HasJavaScriptRestrictions() bool {
	return len(e.scriptPolicies[model.DataMask])+len(e.scriptPolicies[model.RowFilter])+len(e.scriptTagPolicies[model.DataMask])+len(e.scriptTagPolicies[model.RowFilter]) > 0
}
func (e *Engine) indexScriptPolicies() {
	e.scriptPolicies = map[int][]*policyevaluator.TransformPolicy{}
	e.scriptTagPolicies = map[int][]*policyevaluator.TransformPolicy{}
	for kind, list := range e.policies {
		for _, p := range list {
			if p.JavaScriptDisabled {
				e.scriptPolicies[kind] = append(e.scriptPolicies[kind], p)
			}
		}
	}
	for kind, list := range e.tagPolicies {
		for _, p := range list {
			if p.JavaScriptDisabled {
				e.scriptTagPolicies[kind] = append(e.scriptTagPolicies[kind], p)
			}
		}
	}
}
