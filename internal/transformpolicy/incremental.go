package transformpolicy

import "github.com/mmarti42/port/internal/policyengine"

// InheritEvaluators shares previously compiled, untouched evaluators during
// construction of a delta generation. Lists for the two policy types remain
// independent even if a delta changes the type associated with an ID.
func (e *Engine) InheritEvaluators(resources, tags *Engine, changedResources, changedTags map[int64]bool) {
	if resources != nil {
		for kind, list := range e.policies {
			policyengine.ReuseUnchangedEvaluators(list, resources.policies[kind], changedResources)
		}
	}
	if tags != nil {
		for kind, list := range e.tagPolicies {
			policyengine.ReuseUnchangedEvaluators(list, tags.tagPolicies[kind], changedTags)
		}
	}
	e.indexScriptPolicies()
}
