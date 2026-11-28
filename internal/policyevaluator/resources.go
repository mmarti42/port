package policyevaluator

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/mmarti42/port/internal/model"
)

const defaultMatcher = "org.apache.ranger.plugin.resourcematcher.RangerDefaultResourceMatcher"
const pathMatcher = "org.apache.ranger.plugin.resourcematcher.RangerPathResourceMatcher"
const urlMatcher = "org.apache.ranger.plugin.resourcematcher.RangerURLResourceMatcher"
const scriptEvaluator = "org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"
const templateEvaluator = "org.apache.ranger.plugin.conditionevaluator.RangerScriptTemplateConditionEvaluator"

// ServiceSchema holds field, access and condition definitions supplied by Ranger.
type ServiceSchema struct {
	resources           map[string]resourceDef
	grants              map[string][]string
	conditions          map[string]model.ConditionDef
	enableDeny          bool
	accessOrder         []string
	implyingAccessOrder []string
	resourceOrder       []string
}

type resourceDef struct {
	parent                                  string
	wildcard, ignoreCase                    bool
	path, replaceExpressions, replaceTokens bool
	url                                     bool
	quoted                                  bool
	quoteChars                              string
	pathSeparator                           rune
	delimiters                              tokenDelimiters
}

func NewServiceSchema(def model.ServiceDef) (*ServiceSchema, error) {
	s := &ServiceSchema{resources: map[string]resourceDef{}, grants: map[string][]string{}, conditions: map[string]model.ConditionDef{}, enableDeny: true}
	if len(def.ContextEnrichers) != 0 {
		return nil, fmt.Errorf("context enrichers are unsupported")
	}
	if value, exists := def.Options["enableDenyAndExceptionsInPolicies"]; exists {
		s.enableDeny = strings.EqualFold(value, "true")
	}
	for _, field := range def.Resources {
		if field.Matcher != "" && field.Matcher != defaultMatcher && field.Matcher != pathMatcher && field.Matcher != urlMatcher {
			return nil, fmt.Errorf("unsupported resource matcher %q", field.Matcher)
		}
		// RangerBaseService uses accessTypeRestrictions for generating default
		// policies. RangerPolicyRepository evaluates the installed policy itself.
		settings := resourceDef{parent: field.Parent, wildcard: true, ignoreCase: true, path: field.Matcher == pathMatcher, replaceExpressions: true, replaceTokens: true, quoteChars: "\"", pathSeparator: '/', delimiters: defaultDelimiters}
		settings.url = field.Matcher == urlMatcher
		for key, value := range field.MatcherOptions {
			optionChar := func(fallback rune) rune {
				if value == "" {
					return fallback
				}
				c, _ := utf8.DecodeRuneInString(value)
				return c
			}
			switch key {
			case "wildCard":
				settings.wildcard = strings.EqualFold(value, "true")
			case "ignoreCase":
				settings.ignoreCase = strings.EqualFold(value, "true")
			case "quotedCaseSensitive":
				settings.quoted = strings.EqualFold(value, "true")
			case "quoteChars":
				settings.quoteChars = value
			case "pathSeparatorChar":
				settings.pathSeparator = optionChar('/')
			case "tokenDelimiterStart":
				settings.delimiters.start = optionChar('{')
			case "tokenDelimiterEnd":
				settings.delimiters.end = optionChar('}')
			case "tokenDelimiterEscape":
				settings.delimiters.escape = optionChar('\\')
			case "tokenDelimiterPrefix":
				settings.delimiters.prefix = value
			case "replaceReqExpressions":
				settings.replaceExpressions = strings.EqualFold(value, "true")
			case "replaceTokens":
				settings.replaceTokens = strings.EqualFold(value, "true")
			}
		}
		if d := settings.delimiters; d.start == d.escape || d.end == d.escape || strings.ContainsAny(d.prefix, string([]rune{d.start, d.end, d.escape})) {
			settings.replaceTokens = false
		}
		if _, exists := s.resources[field.Name]; exists || field.Name == "" {
			return nil, fmt.Errorf("invalid or duplicate resource %q", field.Name)
		}
		s.resources[field.Name] = settings
		s.resourceOrder = append(s.resourceOrder, field.Name)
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
	// RangerServiceDefHelper collects only the nonempty grant sets in a HashMap.
	// Marker types add grants but are not part of an _any request's access list.
	for _, marker := range def.MarkerAccessTypes {
		name := strings.ToLower(marker.Name)
		s.grants[name] = append(s.grants[name], marker.ImpliedGrants...)
	}
	seenImplying := map[string]bool{}
	for _, a := range append(slices.Clone(def.AccessTypes), def.MarkerAccessTypes...) {
		if len(a.ImpliedGrants) > 0 && !seenImplying[a.Name] {
			s.implyingAccessOrder = append(s.implyingAccessOrder, a.Name)
			seenImplying[a.Name] = true
		}
	}
	sortAccessTypes(s.implyingAccessOrder)
	for _, condition := range def.PolicyConditions {
		if IsStandardCondition(condition.Evaluator) {
			s.conditions[condition.Name] = condition
			continue
		}
		if condition.Evaluator != scriptEvaluator && condition.Evaluator != templateEvaluator {
			return nil, fmt.Errorf("unsupported condition evaluator for %q", condition.Name)
		}
		for key, value := range condition.EvaluatorOptions {
			if key == "enableJsonCtx" || strings.HasPrefix(key, "ui.") || (key == "engineName" && strings.EqualFold(value, "JavaScript")) || (key == "scriptTemplate" && condition.Evaluator == templateEvaluator) {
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
	if !request.FromResourceTemplate && !request.IsAny() && request.AccessType != "_admin" && request.AccessType != model.SuperUserAccess && (!s.hasAccess(request.AccessType) || strings.HasPrefix(request.AccessType, "_")) {
		return fmt.Errorf("unsupported access type %q", request.AccessType)
	}
	if request.ResourceMatchingScope != "" && request.ResourceMatchingScope != "SELF" && request.ResourceMatchingScope != "SELF_OR_DESCENDANTS" {
		return fmt.Errorf("unsupported resource matching scope %q", request.ResourceMatchingScope)
	}
	if request.FromResourceTemplate || request.IsAny() && len(request.Resource.Elements) == 0 {
		return nil
	}
	return validateHierarchy(s, request.Resource.Elements)
}

func (s *ServiceSchema) hasAccess(name string) bool {
	_, ok := s.grants[strings.ToLower(name)]
	return ok
}

func (s *ServiceSchema) AccessTypes() []string { return slices.Clone(s.accessOrder) }

// ResourceString follows RangerAccessResourceImpl.getAsString's service-def order.
func (s *ServiceSchema) ResourceString(r model.AccessResource) string {
	var out strings.Builder
	for _, name := range s.resourceOrder {
		if value, ok := r.Elements[name]; ok {
			if out.Len() > 0 {
				out.WriteByte('/')
			}
			out.WriteString(value)
		}
	}
	return out.String()
}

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

// ResourceMatcher implements one configured Ranger resource definition.
type ResourceMatcher struct {
	any, excludes bool
	values        []resourcePattern
	parent        string
}

func (s *ServiceSchema) CompileResource(name string, resource model.PolicyResource) (ResourceMatcher, error) {
	def, ok := s.resources[name]
	if !ok {
		return ResourceMatcher{}, fmt.Errorf("unknown resource %q", name)
	}
	return compileResource(def, resource)
}

func compileResource(def resourceDef, resource model.PolicyResource) (ResourceMatcher, error) {
	m := ResourceMatcher{excludes: resource.IsExcludes, parent: def.parent}
	for _, value := range resource.Values {
		if value == "" {
			continue
		}
		if strings.Trim(value, "*") == "" && def.wildcard {
			m.any = true
			continue
		}
		p, err := newResourcePattern(value, def, (def.path || def.url) && resource.IsRecursive)
		if err != nil {
			return m, err
		}
		m.values = append(m.values, p)
	}
	m.any = m.any || len(m.values) == 0
	return m, nil
}

// MatchAny corresponds to Ranger's isMatchAny test before applying exclusions.
func (m ResourceMatcher) MatchAny() bool { return m.any }

func (m ResourceMatcher) Matches(value string, r model.AccessRequest) (bool, error) {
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

type resourceSet map[string]ResourceMatcher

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
		// getMatchingHierarchy rejects a gap before a populated child. Public
		// RRN expansion can yield such a request; it has no matching policy.
		if m.parent != "" {
			if _, present := request.Resource.Elements[m.parent]; !present {
				return None, nil
			}
		}
		matched, err := m.Matches(value, request)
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
