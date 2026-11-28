package policyevaluator

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/mmarti42/port/internal/model"
)

const defaultMatcher = "org.apache.ranger.plugin.resourcematcher.RangerDefaultResourceMatcher"
const pathMatcher = "org.apache.ranger.plugin.resourcematcher.RangerPathResourceMatcher"
const scriptEvaluator = "org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"
const templateEvaluator = "org.apache.ranger.plugin.conditionevaluator.RangerScriptTemplateConditionEvaluator"

// ServiceSchema holds field, access and condition definitions supplied by Ranger.
type ServiceSchema struct {
	resources   map[string]resourceDef
	grants      map[string][]string
	conditions  map[string]model.ConditionDef
	enableDeny  bool
	accessOrder []string
}

type resourceDef struct {
	parent                                  string
	wildcard, ignoreCase                    bool
	path, replaceExpressions, replaceTokens bool
}

func NewServiceSchema(def model.ServiceDef) (*ServiceSchema, error) {
	s := &ServiceSchema{resources: map[string]resourceDef{}, grants: map[string][]string{}, conditions: map[string]model.ConditionDef{}, enableDeny: true}
	if len(def.ContextEnrichers) != 0 {
		return nil, fmt.Errorf("context enrichers are unsupported")
	}
	for key, value := range def.Options {
		switch key {
		case "enableDenyAndExceptionsInPolicies":
			s.enableDeny = strings.EqualFold(value, "true")
		case "enableTagBasedPolicies", "ui.pages":
			// Administrative display / repository flags have no per-item semantics.
		default:
			return nil, fmt.Errorf("unsupported service option %q", key)
		}
	}
	for _, field := range def.Resources {
		if field.Matcher != "" && field.Matcher != defaultMatcher && field.Matcher != pathMatcher {
			return nil, fmt.Errorf("unsupported resource matcher %q", field.Matcher)
		}
		if len(field.AccessTypeRestrictions) != 0 {
			return nil, fmt.Errorf("access-type restrictions on %q are unsupported", field.Name)
		}
		settings := resourceDef{parent: field.Parent, wildcard: true, ignoreCase: true, path: field.Matcher == pathMatcher, replaceExpressions: true, replaceTokens: true}
		for key, value := range field.MatcherOptions {
			switch key {
			case "wildCard":
				settings.wildcard = strings.EqualFold(value, "true")
			case "ignoreCase":
				settings.ignoreCase = strings.EqualFold(value, "true")
			case "replaceReqExpressions":
				settings.replaceExpressions = strings.EqualFold(value, "true")
			case "replaceTokens":
				settings.replaceTokens = strings.EqualFold(value, "true")
			default:
				return nil, fmt.Errorf("unsupported matcher option %q on %s", key, field.Name)
			}
		}
		if _, exists := s.resources[field.Name]; exists || field.Name == "" {
			return nil, fmt.Errorf("invalid or duplicate resource %q", field.Name)
		}
		s.resources[field.Name] = settings
	}
	for name := range s.resources {
		seen := map[string]bool{}
		for key := name; key != ""; {
			field, ok := s.resources[key]
			if !ok || seen[key] {
				return nil, fmt.Errorf("missing ancestor or cycle at resource %q", key)
			}
			seen[key] = true
			key = field.parent
		}
	}
	for _, access := range def.AccessTypes {
		name := strings.ToLower(access.Name)
		if _, exists := s.grants[name]; exists || name == "" {
			return nil, fmt.Errorf("invalid or duplicate access type %q", access.Name)
		}
		s.grants[name] = slices.Clone(access.ImpliedGrants)
		s.accessOrder = append(s.accessOrder, name)
	}
	sortAccessTypes(s.accessOrder)
	for _, implied := range s.grants {
		for _, child := range implied {
			if next, ok := s.grants[strings.ToLower(child)]; !ok || len(next) > 0 {
				return nil, fmt.Errorf("unsupported nested or unknown implied grant %q", child)
			}
		}
	}
	for _, condition := range def.PolicyConditions {
		if condition.Evaluator != scriptEvaluator && condition.Evaluator != templateEvaluator {
			return nil, fmt.Errorf("unsupported condition evaluator for %q", condition.Name)
		}
		for key, value := range condition.EvaluatorOptions {
			if strings.HasPrefix(key, "ui.") || (key == "engineName" && strings.EqualFold(value, "JavaScript")) || (key == "scriptTemplate" && condition.Evaluator == templateEvaluator) {
				continue
			}
			return nil, fmt.Errorf("unsupported script option %q on %s", key, condition.Name)
		}
		s.conditions[condition.Name] = condition
	}
	return s, nil
}

// A SELF request or policy names the consecutive levels of one resource hierarchy.
func validateHierarchy[T any](schema *ServiceSchema, fields map[string]T) error {
	if len(fields) == 0 {
		return fmt.Errorf("empty resource is unsupported")
	}
	children := map[string]bool{}
	for name := range fields {
		field, ok := schema.resources[name]
		if !ok {
			return fmt.Errorf("unknown resource %q", name)
		}
		if field.parent != "" {
			if _, ok := fields[field.parent]; !ok {
				return fmt.Errorf("resource %q requires parent %q", name, field.parent)
			}
		}
		if children[field.parent] {
			return fmt.Errorf("resources span multiple branches at %q", field.parent)
		}
		children[field.parent] = true
	}
	return nil
}

func (s *ServiceSchema) ValidateRequest(request model.AccessRequest) error {
	if !request.IsAny() && (!s.hasAccess(request.AccessType) || strings.HasPrefix(request.AccessType, "_")) {
		return fmt.Errorf("unsupported access type %q", request.AccessType)
	}
	if request.ResourceMatchingScope != "" && request.ResourceMatchingScope != "SELF" && request.ResourceMatchingScope != "SELF_OR_DESCENDANTS" {
		return fmt.Errorf("unsupported resource matching scope %q", request.ResourceMatchingScope)
	}
	if request.IsAny() && len(request.Resource.Elements) == 0 {
		return nil
	}
	return validateHierarchy(s, request.Resource.Elements)
}

func (s *ServiceSchema) hasAccess(name string) bool {
	_, ok := s.grants[strings.ToLower(name)]
	return ok
}

func (s *ServiceSchema) AccessTypes() []string { return slices.Clone(s.accessOrder) }

// RangerServiceDefHelper collects names into a Java HashSet. Its iteration
// order resolves which policy ID an _any request reports when several accesses match.
func sortAccessTypes(names []string) {
	capacity := 16
	for len(names) > capacity*3/4 {
		capacity *= 2
	}
	bucket := func(name string) uint32 {
		var hash uint32
		for _, unit := range utf16.Encode([]rune(name)) {
			hash = hash*31 + uint32(unit)
		}
		return (hash ^ (hash >> 16)) & uint32(capacity-1)
	}
	slices.SortStableFunc(names, func(a, b string) int { return cmp.Compare(bucket(a), bucket(b)) })
}

type resourceMatcher struct {
	any, excludes bool
	values        []resourcePattern
}

func compileResource(def resourceDef, resource model.PolicyResource) (resourceMatcher, error) {
	m := resourceMatcher{excludes: resource.IsExcludes}
	for _, value := range resource.Values {
		if value == "" {
			continue
		}
		if strings.Trim(value, "*") == "" && def.wildcard {
			m.any = true
			continue
		}
		p, err := newResourcePattern(value, def, def.path && resource.IsRecursive)
		if err != nil {
			return m, err
		}
		m.values = append(m.values, p)
	}
	m.any = m.any || len(m.values) == 0
	return m, nil
}

func (m resourceMatcher) matches(value string, r model.AccessRequest) (bool, error) {
	if value == "" || value == "*" {
		return m.any && !m.excludes, nil
	}
	if m.any {
		return !m.excludes, nil
	}
	for _, pattern := range m.values {
		matched, err := pattern.matches(value, r)
		if err != nil {
			return false, err
		}
		if matched {
			return !m.excludes, nil
		}
	}
	return m.excludes, nil
}

type resourceSet map[string]resourceMatcher

type MatchType int

const (
	None MatchType = iota
	Descendant
	Self
)

func (set resourceSet) matchType(request model.AccessRequest) (MatchType, error) {
	for name, value := range request.Resource.Elements {
		m, ok := set[name]
		if !ok {
			return None, nil
		}
		matched, err := m.matches(value, request)
		if err != nil || !matched {
			return None, err
		}
	}
	result := Self
	for name, m := range set {
		if _, present := request.Resource.Elements[name]; !present {
			if !m.any {
				result = Descendant
			} else if m.excludes {
				return None, nil
			}
		}
	}
	return result, nil
}
