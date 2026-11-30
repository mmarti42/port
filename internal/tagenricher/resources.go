package tagenricher

import (
	"slices"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
)

type resourceSchema struct {
	elements    *policyevaluator.ServiceSchema
	hierarchies [][]string
}

func newResourceSchema(def model.ServiceDef) (*resourceSchema, error) {
	elements, err := policyevaluator.NewServiceSchema(model.ServiceDef{Resources: def.Resources})
	if err != nil {
		return nil, err
	}
	schema := &resourceSchema{elements: elements}
	children := make(map[string][]string)
	for _, resource := range def.Resources {
		children[resource.Parent] = append(children[resource.Parent], resource.Name)
	}
	var walk func(string, []string)
	walk = func(name string, path []string) {
		path = append(slices.Clone(path), name)
		if len(children[name]) == 0 {
			schema.hierarchies = append(schema.hierarchies, path)
			return
		}
		for _, child := range children[name] {
			walk(child, path)
		}
	}
	for _, root := range children[""] {
		walk(root, nil)
	}
	return schema, nil
}

type serviceResourceMatcher struct {
	scriptSelector bool
	matchers       map[string]policyevaluator.ResourceMatcher
	hierarchies    [][]string
	validHierarchy []string
	policyKeys     map[string]bool
	tagIDs         []int64
}

func (schema *resourceSchema) compile(resource model.ServiceResource) (serviceResourceMatcher, bool, error) {
	result := serviceResourceMatcher{matchers: make(map[string]policyevaluator.ResourceMatcher), policyKeys: make(map[string]bool)}
	for name := range resource.ResourceElements {
		result.policyKeys[name] = true
	}
	if len(result.policyKeys) == 0 {
		return result, false, nil
	}
	for _, hierarchy := range schema.hierarchies {
		if hierarchyContains(hierarchy, result.policyKeys) {
			result.hierarchies = append(result.hierarchies, hierarchy)
			if prefixKeys(hierarchy, result.policyKeys) {
				if result.validHierarchy == nil {
					result.validHierarchy = hierarchy
				} else {
					result.validHierarchy = nil
					break
				}
			}
		}
	}
	if len(result.hierarchies) == 0 {
		return result, false, nil
	}
	// A gap prevents Java's matcher initialization, even when the resource's
	// keys individually occur in a service hierarchy.
	valid := false
	for _, hierarchy := range result.hierarchies {
		valid = valid || prefixKeys(hierarchy, result.policyKeys)
	}
	if !valid {
		return result, false, nil
	}
	for name, element := range resource.ResourceElements {
		matcher, blocked, err := schema.elements.CompileResourceSelector(name, element)
		if err != nil {
			return result, false, err
		}
		result.scriptSelector = result.scriptSelector || blocked
		result.matchers[name] = matcher
	}
	// getMatchingHierarchy may need a branch absent from the tagged resource.
	result.hierarchies = schema.hierarchies
	return result, true, nil
}

func (resource serviceResourceMatcher) matchType(req model.AccessRequest) (string, error) {
	request := req.Resource.Elements
	keys := make(map[string]bool, len(request))
	for name := range request {
		keys[name] = true
	}
	var hierarchy []string
	if resource.validHierarchy != nil {
		if hierarchyContains(resource.validHierarchy, keys) {
			hierarchy = resource.validHierarchy
		}
	} else {
		wanted := resource.policyKeys
		if len(keys) != 0 && !containsKeys(resource.policyKeys, keys) {
			if !containsKeys(keys, resource.policyKeys) {
				return "NONE", nil
			}
			wanted = keys
		}
		for _, candidate := range resource.hierarchies {
			if hierarchyContains(candidate, wanted) && (hierarchy == nil || len(candidate) < len(hierarchy)) {
				hierarchy = candidate
			}
		}
	}
	if hierarchy == nil || !prefixKeys(hierarchy, keys) {
		return "NONE", nil
	}
	lastNonAny, matcherCount := -1, 0
	for _, name := range hierarchy {
		matcher, ok := resource.matchers[name]
		if !ok {
			break
		}
		if !matcher.MatchAny() {
			lastNonAny = matcherCount
		}
		matcherCount++
	}
	matchType := "NONE"
	if len(keys) == 0 {
		matchType = "SELF"
	}
	for _, name := range hierarchy {
		matcher, exists := resource.matchers[name]
		value, present := request[name]
		if !exists {
			if present {
				matchType = "ANCESTOR"
			}
			break
		}
		if present || matcher.MatchAny() {
			matched, err := matcher.Matches(value, req)
			if err != nil {
				return "NONE", err
			}
			if !matched {
				return "NONE", nil
			}
			matchType = "SELF"
		}
	}
	if matchType == "SELF" && len(keys) < len(resource.policyKeys) {
		if len(keys) > lastNonAny {
			return "SELF_AND_ALL_DESCENDANTS", nil
		}
		return "DESCENDANT", nil
	}
	return matchType, nil
}

func hierarchyContains(hierarchy []string, keys map[string]bool) bool {
	for key := range keys {
		if !slices.Contains(hierarchy, key) {
			return false
		}
	}
	return true
}

func prefixKeys(hierarchy []string, keys map[string]bool) bool {
	skipped := false
	for _, name := range hierarchy {
		if !keys[name] {
			skipped = true
		} else if skipped {
			return false
		}
	}
	return true
}

func containsKeys(superset, subset map[string]bool) bool {
	for key := range subset {
		if !superset[key] {
			return false
		}
	}
	return true
}
