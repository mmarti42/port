package policyevaluator

import (
	"github.com/mmarti42/port/internal/jtext"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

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
	kind                  patternKind
	template              expressionTemplate
	ignoreCase, tokens    bool
	wildcard              *regexp.Regexp
	caseSensitiveWildcard *regexp.Regexp
	quoteChars            string
	delimiters            tokenDelimiters
	pathSeparator         rune
	url                   bool
}

func newResourcePattern(value string, def resourceDef, recursive bool) (resourcePattern, error) {
	p := resourcePattern{ignoreCase: def.ignoreCase}
	p.url = def.url
	p.pathSeparator = def.pathSeparator
	if p.pathSeparator == 0 {
		p.pathSeparator = '/'
	}
	p.delimiters = def.delimiters
	if p.delimiters.start == 0 {
		p.delimiters = defaultDelimiters
	}
	if def.quoted && !def.path && !(def.url && recursive) && def.ignoreCase {
		p.quoteChars = def.quoteChars
	}
	if recursive {
		if def.wildcard && strings.HasSuffix(value, string(p.pathSeparator)) {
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
	p.tokens = def.replaceTokens && (len(p.template.parts) > 0 || p.delimiters.hasToken(value))
	if p.kind == wildcardPattern && !p.dynamic() && utf8.ValidString(value) {
		var err error
		p.wildcard, err = wildcardRegex(value, p.ignoreCase)
		if err != nil {
			return p, err
		}
		if p.quoteChars != "" {
			p.caseSensitiveWildcard, err = wildcardRegex(value, false)
			if err != nil {
				return p, err
			}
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
	first, _ := utf8.DecodeRuneInString(value)
	quoted := p.quoteChars != "" && strings.ContainsRune(p.quoteChars, first)
	ignoreCase := p.ignoreCase && !quoted
	if p.wildcard != nil && utf8.ValidString(value) {
		if quoted {
			return p.caseSensitiveWildcard.MatchString(value), nil
		}
		return p.wildcard.MatchString(value), nil
	}
	expected, err := p.template.resolve(r)
	if err != nil {
		return false, err
	}
	if p.tokens {
		expected = p.delimiters.replace(expected, r, false)
	}
	if !utf8.ValidString(value) || !utf8.ValidString(expected) {
		value, expected, err = matchableJavaStrings(value, expected)
		if err != nil {
			return false, err
		}
	}
	if p.kind == wildcardPattern || p.kind == recursiveWildcardPattern {
		re, err := wildcardRegex(expected, ignoreCase)
		if err != nil {
			return false, err
		}
		if p.kind == recursiveWildcardPattern {
			if p.url {
				return recursiveURLMatch(value, re, p.pathSeparator), nil
			}
			return recursiveWildcardMatch(value, expected, re, ignoreCase, p.pathSeparator), nil
		}
		return re.MatchString(value), nil
	}
	if ignoreCase {
		value, expected = strings.ToLower(value), strings.ToLower(expected)
	}
	switch p.kind {
	case prefixPattern:
		return strings.HasPrefix(value, expected), nil
	case suffixPattern:
		return strings.HasSuffix(value, expected), nil
	case recursivePathPattern:
		sep := string(p.pathSeparator)
		dir := strings.TrimSuffix(expected, sep)
		return value == dir || strings.HasPrefix(value, dir+sep), nil
	default:
		return value == expected, nil
	}
}

// RangerURLResourceMatcher keeps the scheme while testing each complete
// resource prefix. Its scheme test requires :// and rejects :/// anywhere.
func recursiveURLMatch(input string, re *regexp.Regexp, sep rune) bool {
	url := strings.TrimSpace(input)
	if !strings.Contains(url, "://") || strings.Contains(url, ":///") {
		return false
	}
	colon := strings.IndexByte(url, ':')
	if colon+3 > len(url) {
		return false
	}
	parts := strings.FieldsFunc(url[colon+2:], func(c rune) bool { return c == sep })
	if len(parts) == 0 {
		return re.MatchString(input)
	}
	var prefix strings.Builder
	prefix.WriteString(url[:colon+3])
	if strings.HasPrefix(input, string(sep)) {
		prefix.WriteRune(sep)
	}
	for i, part := range parts {
		prefix.WriteString(part)
		if re.MatchString(prefix.String()) {
			return true
		}
		if i < len(parts)-1 || strings.HasSuffix(url, string(sep)) {
			prefix.WriteRune(sep)
		}
	}
	return re.MatchString(prefix.String())
}

// RangerPathResourceMatcher.isRecursiveWildCardMatch tests each complete path
// prefix, including a trailing separator before a terminal star.
func recursiveWildcardMatch(value, pattern string, re *regexp.Regexp, ignoreCase bool, separator rune) bool {
	split := func(s string) []string { return strings.FieldsFunc(s, func(r rune) bool { return r == separator }) }
	parts, expected := split(value), split(pattern)
	if len(parts) == 0 {
		return value != "" && re.MatchString(value)
	}
	var prefix strings.Builder
	if strings.HasPrefix(value, string(separator)) {
		prefix.WriteRune(separator)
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
		prefix.WriteRune(separator)
	}
	return literal && (len(parts) == len(expected) || strings.HasSuffix(value, string(separator)) && len(parts)+1 == len(expected) && expected[len(parts)] == "*")
}

type tokenDelimiters struct {
	start, end, escape rune
	prefix             string
}

var defaultDelimiters = tokenDelimiters{start: '{', end: '}', escape: '\\'}

func (d tokenDelimiters) hasToken(text string) bool {
	return strings.ContainsRune(text, d.escape) || strings.ContainsRune(text, d.start) && strings.ContainsRune(text, d.end)
}

// StringTokenReplacer runs after request expressions. Unknown context tokens
// survive verbatim, and escaped delimiters are preserved as literal characters.
func (d tokenDelimiters) replace(text string, r model.AccessRequest, wildcard bool) string {
	if !d.hasToken(text) {
		return text
	}
	var out, token strings.Builder
	inside := false
	dest := &out

	for i := 0; i < len(text); {
		from := i
		ch, n := jtext.CodePoint(text[i:])
		i += n
		switch {
		case ch == d.escape && i < len(text):
			nextAt := i
			next, k := jtext.CodePoint(text[i:])
			i += k
			if next != d.escape && !(inside && next == d.end) && !(!inside && next == d.start) {
				dest.WriteRune(ch)
			}
			dest.WriteString(text[nextAt:i])
		case !inside && ch == d.start:
			inside = true
			token.Reset()
			dest = &token
		case inside && ch == d.end:
			raw := token.String()
			name, replaceable := strings.CutPrefix(raw, d.prefix)
			switch {
			case !replaceable:
				out.WriteString(string(d.start) + raw + string(d.end))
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
			case r.Context["token:"+name] != nil:
				out.WriteString(model.JavaValueString(r.Context["token:"+name]))
			default:
				out.WriteString(string(d.start) + raw + string(d.end))
			}
			inside = false
			dest = &out
		default:
			dest.WriteString(text[from:i])
		}
	}
	if inside {
		out.WriteString(string(d.start) + token.String())
	}
	return out.String()
}
