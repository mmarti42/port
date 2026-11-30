package policyengine

// Delta updates in Ranger copy a repository's evaluator pointers. The objects
// retain per-item initialization state. A policy mentioned by a delta receives
// a new evaluator even if its ID, version and JSON are otherwise unchanged.
// These methods operate on a newly built engine before it is published.
func (e *RangerPolicyEngine) InheritEvaluators(resources, tags *RangerPolicyEngine, changedResources, changedTags map[int64]bool) {
	if resources != nil {
		ReuseUnchangedEvaluators(e.policies, resources.policies, changedResources)
	}
	if tags != nil {
		ReuseUnchangedEvaluators(e.tagPolicies, tags.tagPolicies, changedTags)
	}
	e.indexScriptPolicies()
}

// ReuseUnchangedEvaluators applies the same rule to ACCESS, DATAMASK and
// ROWFILTER lists. The newly compiled list already has its final precedence.
func ReuseUnchangedEvaluators[T interface{ Origin() (int64, *int64) }](next, previous []T, changed map[int64]bool) {
	if len(next) == 0 || len(previous) == 0 {
		return
	}
	byID := make(map[int64]T, len(previous))
	for _, e := range previous {
		id, _ := e.Origin()
		if !changed[id] {
			byID[id] = e
		}
	}
	for i, e := range next {
		id, _ := e.Origin()
		if old, ok := byID[id]; ok {
			next[i] = old
		}
	}
}
