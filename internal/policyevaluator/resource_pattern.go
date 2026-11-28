package policyevaluator

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/requestprocessor"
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
	wildcard           []filenameToken
	quoteChars         string
	delimiters         tokenDelimiters
	pathSeparator      rune
	url                bool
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
	if (p.kind == wildcardPattern || p.kind == recursiveWildcardPattern) && !p.dynamic() {
		p.wildcard = filenameTokens(value)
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
	if p.kind == wildcardPattern && p.wildcard != nil {
		return matchesFilename(p.wildcard, value, ignoreCase), nil
	}
	expected, err := p.template.resolve(r)
	if err != nil {
		return false, err
	}
	if p.tokens {
		expected = p.delimiters.replace(expected, r, false)
	}
	if p.kind == wildcardPattern || p.kind == recursiveWildcardPattern {
		tokens := p.wildcard
		if tokens == nil {
			tokens = filenameTokens(expected)
		}
		match := func(text string) bool { return matchesFilename(tokens, text, ignoreCase) }
		if p.kind == recursiveWildcardPattern {
			if p.url {
				return recursiveURLMatch(value, match, p.pathSeparator), nil
			}
			return recursiveWildcardMatch(value, expected, match, ignoreCase, p.pathSeparator), nil
		}
		return match(value), nil
	}
	switch p.kind {
	case prefixPattern:
		return matchesResourceAffix(value, expected, ignoreCase, prefixPattern), nil
	case suffixPattern:
		return matchesResourceAffix(value, expected, ignoreCase, suffixPattern), nil
	case recursivePathPattern:
		sep := string(p.pathSeparator)
		dir := strings.TrimSuffix(expected, sep)
		return matchesResourceText(value, dir, ignoreCase) || matchesResourceAffix(value, dir+sep, ignoreCase, prefixPattern), nil
	default:
		return matchesResourceText(value, expected, ignoreCase), nil
	}
}

func matchesResourceText(value, expected string, ignoreCase bool) bool {
	return value == expected || ignoreCase && requestprocessor.EqualFoldJava(value, expected)
}

// Commons Lang compares a region measured in UTF-16 units. Its byte length
// can change with case, and a region can end in the middle of a surrogate pair.
func matchesResourceAffix(value, affix string, ignoreCase bool, kind patternKind) bool {
	if len(affix) <= len(value) {
		region := value[:len(affix)]
		if kind == suffixPattern {
			region = value[len(value)-len(affix):]
		}
		if region == affix {
			return true
		}
		if isASCII(region) && isASCII(affix) {
			return ignoreCase && strings.EqualFold(region, affix)
		}
	}
	if !ignoreCase && utf8.ValidString(affix) {
		return false
	}
	resource := jtext.Units(value)
	token := filenameToken{literal: affix, units: jtext.Units(affix)}
	if len(token.units) > len(resource) {
		return false
	}
	if kind == suffixPattern {
		resource = resource[len(resource)-len(token.units):]
	}
	return token.matchesLiteral(resource, ignoreCase)
}

func isASCII(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// RangerURLResourceMatcher keeps the scheme while testing each complete
// resource prefix. Its scheme test requires :// and rejects :/// anywhere.
func recursiveURLMatch(input string, match func(string) bool, sep rune) bool {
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
		return match(input)
	}
	var prefix strings.Builder
	prefix.WriteString(url[:colon+3])
	if strings.HasPrefix(input, string(sep)) {
		prefix.WriteRune(sep)
	}
	for i, part := range parts {
		prefix.WriteString(part)
		if match(prefix.String()) {
			return true
		}
		if i < len(parts)-1 || strings.HasSuffix(url, string(sep)) {
			prefix.WriteRune(sep)
		}
	}
	return match(prefix.String())
}

// RangerPathResourceMatcher.isRecursiveWildCardMatch tests each complete path
// prefix, including a trailing separator before a terminal star.
func recursiveWildcardMatch(value, pattern string, match func(string) bool, ignoreCase bool, separator rune) bool {
	split := func(s string) []string { return strings.FieldsFunc(s, func(r rune) bool { return r == separator }) }
	parts, expected := split(value), split(pattern)
	if len(parts) == 0 {
		return value != "" && match(value)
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
			if literal && !matchesResourceText(part, expected[i], ignoreCase) {
				return false
			}
		}
		if !literal && match(prefix.String()) {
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
