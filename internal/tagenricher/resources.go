package tagenricher

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/mmarti42/port/internal/model"
)

const defaultResourceMatcher = "org.apache.ranger.plugin.resourcematcher.RangerDefaultResourceMatcher"

type resourceSchema struct {
	fields      map[string]model.ResourceDef
	hierarchies [][]string
}

func newResourceSchema(def model.ServiceDef) (*resourceSchema, error) {
	schema := &resourceSchema{fields: make(map[string]model.ResourceDef)}
	children := make(map[string][]string)
	for _, resource := range def.Resources {
		if resource.Name == "" {
			return nil, fmt.Errorf("resource name is empty")
		}
		if _, exists := schema.fields[resource.Name]; exists {
			return nil, fmt.Errorf("duplicate resource %q", resource.Name)
		}
		if resource.Matcher != "" && resource.Matcher != defaultResourceMatcher {
			return nil, fmt.Errorf("unsupported tag resource matcher %q", resource.Matcher)
		}
		for option := range resource.MatcherOptions {
			switch option {
			case "wildCard", "ignoreCase", "quotedCaseSensitive", "quoteChars", "replaceTokens", "replaceReqExpressions", "tokenDelimiterStart", "tokenDelimiterEnd", "tokenDelimiterEscape", "tokenDelimiterPrefix", "pathSeparatorChar":
			default:
				return nil, fmt.Errorf("unsupported tag matcher option %q on %s", option, resource.Name)
			}
		}
		schema.fields[resource.Name] = resource
		children[resource.Parent] = append(children[resource.Parent], resource.Name)
	}
	for _, resource := range def.Resources {
		seen := make(map[string]bool)
		for name := resource.Name; name != ""; {
			field, exists := schema.fields[name]
			if !exists || seen[name] {
				return nil, fmt.Errorf("missing ancestor or cycle at resource %q", name)
			}
			seen[name] = true
			name = field.Parent
		}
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

type elementMatcher struct {
	any, excludes, quotedCaseSensitive bool
	quoteChars                         string
	caseSensitive, caseInsensitive     []*regexp.Regexp
}

func compileElement(def model.ResourceDef, resource model.PolicyResource) (elementMatcher, error) {
	boolOption := func(name string, fallback bool) bool {
		value, exists := def.MatcherOptions[name]
		if !exists {
			return fallback
		}
		return strings.EqualFold(value, "true")
	}
	wildcard := boolOption("wildCard", true)
	ignoreCase := boolOption("ignoreCase", true)
	replaceTokens := boolOption("replaceTokens", true)
	matcher := elementMatcher{excludes: resource.IsExcludes, quotedCaseSensitive: boolOption("quotedCaseSensitive", false), quoteChars: "\""}
	if chars, exists := def.MatcherOptions["quoteChars"]; exists {
		matcher.quoteChars = chars
	}
	for _, value := range resource.Values {
		if value == "" {
			continue
		}
		if replaceTokens && strings.ContainsAny(value, "{}") {
			return matcher, fmt.Errorf("dynamic tagged resource values require request token expansion: %q", value)
		}
		if replaceTokens {
			for _, option := range []string{"tokenDelimiterStart", "tokenDelimiterEnd"} {
				if delimiter := def.MatcherOptions[option]; delimiter != "" && strings.ContainsAny(value, delimiter) {
					return matcher, fmt.Errorf("dynamic tagged resource values require custom-delimiter expansion: %q", value)
				}
			}
		}
		if boolOption("replaceReqExpressions", true) && (strings.Contains(value, "${{") || strings.Contains(value, "[[")) {
			return matcher, fmt.Errorf("dynamic tagged resource values require request expression expansion: %q", value)
		}
		if wildcard && strings.Trim(value, "*") == "" {
			matcher.any = true
			break
		}
		pattern := regexp.QuoteMeta(value)
		if wildcard {
			pattern = strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(pattern)
		}
		matcher.caseSensitive = append(matcher.caseSensitive, regexp.MustCompile("(?s)^"+pattern+"$"))
		flags := "(?s)"
		if ignoreCase {
			flags = "(?is)"
		}
		matcher.caseInsensitive = append(matcher.caseInsensitive, regexp.MustCompile(flags+"^"+pattern+"$"))
	}
	matcher.any = matcher.any || len(matcher.caseSensitive) == 0
	return matcher, nil
}

func (matcher elementMatcher) matches(value string) bool {
	allValues := value == "" || value == "*"
	matched := matcher.any
	if !matched && !allValues {
		patterns := matcher.caseInsensitive
		if matcher.quotedCaseSensitive && strings.ContainsRune(matcher.quoteChars, []rune(value)[0]) {
			patterns = matcher.caseSensitive
		}
		for _, pattern := range patterns {
			if pattern.MatchString(value) {
				matched = true
				break
			}
		}
	}
	if matcher.excludes && (!allValues || matcher.any) {
		matched = !matched
	}
	return matched
}

type serviceResourceMatcher struct {
	matchers       map[string]elementMatcher
	hierarchies    [][]string
	validHierarchy []string
	policyKeys     map[string]bool
	tagIDs         []int64
}

func (schema *resourceSchema) compile(resource model.ServiceResource) (serviceResourceMatcher, bool, error) {
	result := serviceResourceMatcher{matchers: make(map[string]elementMatcher), policyKeys: make(map[string]bool)}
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
		matcher, err := compileElement(schema.fields[name], element)
		if err != nil {
			return result, false, err
		}
		result.matchers[name] = matcher
	}
	// getMatchingHierarchy may need a branch absent from the tagged resource.
	result.hierarchies = schema.hierarchies
	return result, true, nil
}

func (resource serviceResourceMatcher) matchType(request map[string]string) string {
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
				return "NONE"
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
		return "NONE"
	}
	lastNonAny, matcherCount := -1, 0
	for _, name := range hierarchy {
		matcher, ok := resource.matchers[name]
		if !ok {
			break
		}
		if !matcher.any {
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
		if present || matcher.any {
			if !matcher.matches(value) {
				return "NONE"
			}
			matchType = "SELF"
		}
	}
	if matchType == "SELF" && len(keys) < len(resource.policyKeys) {
		if len(keys) > lastNonAny {
			return "SELF_AND_ALL_DESCENDANTS"
		}
		return "DESCENDANT"
	}
	return matchType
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
