package policyengine

import (
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
)

// DisabledJavaScriptResult runs before priority, superuser and repository short
// circuits. A quarantined applicable policy cannot be bypassed by a grant.
func (e *RangerPolicyEngine) DisabledJavaScriptResult(r model.AccessRequest, tags []model.TagForEval) (model.AccessResult, bool, error) {
	if !e.HasJavaScriptRestrictions() {
		return model.AccessResult{}, false, nil
	}
	r = e.roles.Resolve(r)
	r.Tags = tags
	r.CurrentTag = nil
	for _, p := range e.scriptPolicies {
		if ok, err := p.MatchesDisabledJavaScript(r); err != nil {
			return model.AccessResult{}, false, err
		} else if ok {
			return p.JavaScriptDenied(), true, nil
		}
	}
	for _, p := range e.scriptTagPolicies {
		for i := range tags {
			scope, err := TagScope(r, tags[i])
			if err != nil {
				return model.AccessResult{}, false, err
			}
			if scope == policyevaluator.None {
				continue
			}
			if ok, err := p.MatchesDisabledJavaScript(TagRequest(r, &tags[i])); err != nil {
				return model.AccessResult{}, false, err
			} else if ok {
				return p.JavaScriptDenied(), true, nil
			}
		}
	}
	return model.AccessResult{}, false, nil
}

func (e *RangerPolicyEngine) HasJavaScriptRestrictions() bool {
	return len(e.scriptPolicies)+len(e.scriptTagPolicies) > 0
}
func (e *RangerPolicyEngine) indexScriptPolicies() {
	e.scriptPolicies = nil
	e.scriptTagPolicies = nil
	for _, p := range e.policies {
		if p.JavaScriptDisabled {
			e.scriptPolicies = append(e.scriptPolicies, p)
		}
	}
	for _, p := range e.tagPolicies {
		if p.JavaScriptDisabled {
			e.scriptTagPolicies = append(e.scriptTagPolicies, p)
		}
	}
}
