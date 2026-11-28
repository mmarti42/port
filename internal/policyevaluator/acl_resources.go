package policyevaluator

import (
	"fmt"
	"slices"

	"github.com/mmarti42/port/internal/model"
)

// RangerAbstractPolicyEvaluator builds a second matcher with substituted
// wildcards for resources which can depend on the requesting user.
func compileWildcardResources(fields map[string]model.PolicyResource, schema *ServiceSchema) (resourceSet, error) {
	result := resourceSet{}
	for name, res := range fields {
		def := schema.resources[name]
		def.wildcard = true
		values := slices.Clone(res.Values)
		for i, v := range values {
			v = expressionPattern.ReplaceAllString(v, "*")
			if def.replaceTokens {
				v = def.delimiters.replace(v, model.AccessRequest{}, true)
			}
			values[i] = v
		}
		res.Values = values
		m, err := compileResource(def, res)
		if err != nil {
			return nil, fmt.Errorf("wildcard ACL resource %s: %w", name, err)
		}
		result[name] = m
	}
	return result, nil
}

// ACLResourceMatch follows the resource loop in RangerAbstractPolicyEvaluator.getResourceACLs.
// A conditional match on an earlier resource set persists when a later set matches directly.
func (e *RangerDefaultPolicyEvaluator) ACLResourceMatch(r model.AccessRequest) (matched, conditional bool, err error) {
	accepts := func(m MatchType) bool {
		return m == Self || m == Descendant && r.ResourceMatchingScope == "SELF_OR_DESCENDANTS"
	}
	for i, set := range e.resources {
		m, err := set.matchType(r)
		if err != nil {
			return false, false, err
		}
		if accepts(m) {
			return true, conditional, nil
		}
		if wildcard := e.aclWildcards[i]; wildcard != nil && !conditional {
			m, err = wildcard.matchType(r)
			if err != nil {
				return false, false, err
			}
			conditional = accepts(m)
		}
	}
	return conditional, conditional, nil
}
