package policyevaluator

import (
	"regexp"
	"slices"
	"strings"

	"github.com/mmarti42/port/internal/model"
)

type patternKind int

const (
	exactPattern patternKind = iota
	prefixPattern
	suffixPattern
	wildcardPattern
	recursivePathPattern
	recursiveWildcardPattern
)

// The matcher class is selected from the policy text before substitution. A
// '*' in a user attribute cannot turn an exact string matcher into a wildcard.
type resourcePattern struct {
	kind               patternKind
	template           expressionTemplate
	ignoreCase, tokens bool
	wildcard           *regexp.Regexp
}

func newResourcePattern(value string, def resourceDef, recursive bool) (resourcePattern, error) {
	p := resourcePattern{ignoreCase: def.ignoreCase}
	if recursive {
		if def.wildcard && strings.HasSuffix(value, "/") {
			value += "*"
		}
		if def.wildcard && strings.ContainsAny(value, "*?") {
			p.kind = recursiveWildcardPattern
		} else {
			p.kind = recursivePathPattern
		}
	} else if def.wildcard {
		withoutLeading := strings.TrimLeft(value, "*")
		withoutTrailing := strings.TrimRight(value, "*")
		switch {
		case !strings.ContainsAny(value, "*?"):
		case len(value) != len(withoutLeading) && !strings.ContainsAny(withoutLeading, "*?"):
			p.kind, value = suffixPattern, withoutLeading
		case len(value) != len(withoutTrailing) && !strings.ContainsAny(withoutTrailing, "*?"):
			p.kind, value = prefixPattern, withoutTrailing
		default:
			p.kind = wildcardPattern
		}
	}
	p.template.text = value
	if def.replaceExpressions {
		var err error
		p.template, err = compileTemplate(value)
		if err != nil {
			return p, err
		}
	}
	p.tokens = def.replaceTokens && (len(p.template.parts) > 0 || hasResourceToken(value))
	if p.kind == wildcardPattern && !p.dynamic() {
		var err error
		p.wildcard, err = wildcardRegex(value, p.ignoreCase)
		if err != nil {
			return p, err
		}
	}
	return p, nil
}

func (p resourcePattern) dynamic() bool { return p.tokens || len(p.template.parts) > 0 }

func wildcardRegex(value string, ignoreCase bool) (*regexp.Regexp, error) {
	flags := "(?s)"
	if ignoreCase {
		flags = "(?is)"
	}
	pattern := strings.NewReplacer("\\*", ".*", "\\?", ".").Replace(regexp.QuoteMeta(value))
	return regexp.Compile(flags + "^" + pattern + "$")
}

func (p resourcePattern) matches(value string, r model.AccessRequest) (bool, error) {
	if p.wildcard != nil {
		return p.wildcard.MatchString(value), nil
	}
	expected, err := p.template.resolve(r)
	if err != nil {
		return false, err
	}
	if p.tokens {
		expected = replaceResourceTokens(expected, r, false)
	}
	if p.kind == wildcardPattern || p.kind == recursiveWildcardPattern {
		re, err := wildcardRegex(expected, p.ignoreCase)
		if err != nil {
			return false, err
		}
		if p.kind == recursiveWildcardPattern {
			return recursiveWildcardMatch(value, expected, re, p.ignoreCase), nil
		}
		return re.MatchString(value), nil
	}
	if p.ignoreCase {
		value, expected = strings.ToLower(value), strings.ToLower(expected)
	}
	switch p.kind {
	case prefixPattern:
		return strings.HasPrefix(value, expected), nil
	case suffixPattern:
		return strings.HasSuffix(value, expected), nil
	case recursivePathPattern:
		dir := strings.TrimSuffix(expected, "/")
		return value == dir || strings.HasPrefix(value, dir+"/"), nil
	default:
		return value == expected, nil
	}
}

// RangerPathResourceMatcher.isRecursiveWildCardMatch tests each complete path
// prefix, including a trailing separator before a terminal star.
func recursiveWildcardMatch(value, pattern string, re *regexp.Regexp, ignoreCase bool) bool {
	split := func(s string) []string { return strings.FieldsFunc(s, func(r rune) bool { return r == '/' }) }
	parts, expected := split(value), split(pattern)
	if len(parts) == 0 {
		return value != "" && re.MatchString(value)
	}
	var prefix strings.Builder
	if strings.HasPrefix(value, "/") {
		prefix.WriteByte('/')
	}
	literal := true
	for i, part := range parts {
		prefix.WriteString(part)
		if literal {
			literal = i < len(expected) && !strings.ContainsAny(expected[i], "*?")
			if literal && part != expected[i] && !(ignoreCase && strings.EqualFold(part, expected[i])) {
				return false
			}
		}
		if !literal && re.MatchString(prefix.String()) {
			return true
		}
		prefix.WriteByte('/')
	}
	return literal && (len(parts) == len(expected) || strings.HasSuffix(value, "/") && len(parts)+1 == len(expected) && expected[len(parts)] == "*")
}

func hasResourceToken(text string) bool {
	return strings.ContainsRune(text, '\\') || strings.Contains(text, "{") && strings.Contains(text, "}")
}

// StringTokenReplacer runs after request expressions. Unknown context tokens
// survive verbatim, and escaped delimiters are preserved as literal characters.
func replaceResourceTokens(text string, r model.AccessRequest, wildcard bool) string {
	if !hasResourceToken(text) {
		return text
	}
	var out, token strings.Builder
	inside := false
	dest := &out
	for i := 0; i < len(text); i++ {
		ch := text[i]
		switch {
		case ch == '\\' && i+1 < len(text):
			i++
			next := text[i]
			if next != '\\' && !(inside && next == '}') && !(!inside && next == '{') {
				dest.WriteByte(ch)
			}
			dest.WriteByte(next)
		case !inside && ch == '{':
			inside = true
			token.Reset()
			dest = &token
		case inside && ch == '}':
			name := token.String()
			switch {
			case wildcard:
				out.WriteByte('*')
			case name == "USER":
				out.WriteString(r.User)
			case name == "OWNER" && r.Resource.OwnerUser != nil:
				out.WriteString(*r.Resource.OwnerUser)
			case name == "ROLES" && r.UserRoles != nil:
				roles := slices.Clone(r.UserRoles)
				sortAccessTypes(roles)
				out.WriteString("[" + strings.Join(roles, ", ") + "]")
			default:
				out.WriteString("{" + name + "}")
			}
			inside = false
			dest = &out
		default:
			dest.WriteByte(ch)
		}
	}
	if inside {
		out.WriteString("{" + token.String())
	}
	return out.String()
}
