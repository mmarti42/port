package kerberos

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mmarti42/port/internal/requestprocessor"
)

// Only the fixed Hadoop rule and principal grammars use regexp. Every pattern
// supplied by the administrator goes through the Java-compatible compiler.
var nameRuleGrammar = regexp.MustCompile(`^[ \t\n\x0b\f\r]*(DEFAULT|RULE:\[([0-9]*):([^\]]*)\](?:\(([^)]*)\))?(?:s/([^/]*)/([^/]*)/(g)?)?)/?(L)?`)
var principalGrammar = regexp.MustCompile(`\A([^/@]+)(?:/([^/@]+))?(?:@([^/@]+))?\z`)

type nameRule struct {
	useDefault  bool
	count       int
	format      string
	match, from *requestprocessor.JavaPattern
	replacement string
	all, lower  bool
}

// NameRules applies Hadoop KerberosName in the default "hadoop" mechanism
// selected by Ranger PDP's inbound KerberosAuthNHandler.
type NameRules struct {
	realm string
	rules []nameRule
}

func javaBlank(s string) bool {
	return strings.TrimFunc(s, func(r rune) bool {
		return r >= 0x1c && r <= 0x1f || unicode.IsSpace(r) && r != 0x85 && r != 0xa0 && r != 0x2007 && r != 0x202f
	}) == ""
}

func NewNameRules(source, defaultRealm string) (*NameRules, error) {
	if !utf8.ValidString(source) {
		return nil, fmt.Errorf("invalid UTF-8 in auth_to_local rule")
	}
	if javaBlank(source) {
		source = "DEFAULT"
	}
	source = strings.TrimFunc(source, func(r rune) bool { return r <= 0x20 })
	n := &NameRules{realm: defaultRealm}
	for source != "" {
		pos := nameRuleGrammar.FindStringSubmatchIndex(source)
		if pos == nil {
			return nil, fmt.Errorf("invalid Hadoop auth_to_local rule: %q", source)
		}
		field := func(i int) string {
			if pos[i*2] < 0 {
				return ""
			}
			return source[pos[i*2]:pos[i*2+1]]
		}
		r := nameRule{useDefault: field(1) == "DEFAULT"}
		if !r.useDefault {
			count, err := strconv.ParseInt(field(2), 10, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid auth_to_local component count: %w", err)
			}
			r.count, r.format = int(count), field(3)
			// Empty patterns match differently from an absent clause.
			if pos[8] >= 0 {
				r.match, err = requestprocessor.CompileJavaPattern(field(4), true)
				if err != nil {
					return nil, fmt.Errorf("auth_to_local match %q: %w", field(4), err)
				}
			}
			if pos[10] >= 0 {
				r.from, err = requestprocessor.CompileJavaPattern(field(5), false)
				if err != nil {
					return nil, fmt.Errorf("auth_to_local substitution %q: %w", field(5), err)
				}
			}
			r.replacement, r.all, r.lower = field(6), field(7) == "g", field(8) == "L"
		}
		n.rules = append(n.rules, r)
		source = source[pos[1]:]
	}
	return n, nil
}

func expandName(format string, params []string) (string, bool) {
	var result strings.Builder
	for {
		prefix, tail, found := strings.Cut(format, "$")
		result.WriteString(prefix)
		if !found {
			return result.String(), true
		}
		i := 0
		for i < len(tail) && tail[i] >= '0' && tail[i] <= '9' {
			i++
		}
		n, err := strconv.ParseInt(tail[:i], 10, 32)
		if err != nil || int(n) >= len(params) {
			return "", false
		}
		result.WriteString(params[n])
		format = tail[i:]
	}
}

func defaultShortName(principal string) string {
	first, _, _ := strings.Cut(principal, "@")
	first, _, _ = strings.Cut(first, "/")
	return first
}

// Map implements Ranger's fallback to the primary component on a Hadoop
// no-match, malformed input, non-simple result, bad format, or blank result.
// An execution error specific to the Go implementation has no Java outcome
// and is reported to the caller, which can reject the authentication attempt.
func (n *NameRules) Map(principal string) (string, error) {
	if !utf8.ValidString(principal) {
		return "", fmt.Errorf("invalid UTF-8 in Kerberos principal")
	}
	parts := principalGrammar.FindStringSubmatch(principal)
	if parts == nil {
		// KerberosName treats a number of noncanonical names without a
		// realm as already local (including those with multiple slashes).
		if !strings.Contains(principal, "@") && !javaBlank(principal) {
			return principal, nil
		}
		return defaultShortName(principal), nil
	}
	primary, host, realm := parts[1], parts[2], parts[3]
	if host == "" && realm == "" || n == nil {
		return primary, nil
	}
	params := []string{realm, primary}
	if host != "" {
		params = append(params, host)
	}
	if realm == "" {
		params[0] = "null"
	} // StringBuilder.append((String)null)
	for _, r := range n.rules {
		if r.useDefault {
			if realm != "" && realm == n.realm {
				return primary, nil
			}
			continue
		}
		if r.count != len(params)-1 {
			continue
		}
		value, ok := expandName(r.format, params)
		if !ok {
			break
		}
		if r.match != nil {
			matches, err := r.match.Matches(value)
			if err != nil {
				return "", err
			}
			if !matches {
				continue
			}
		}
		if r.from != nil {
			updated, err := r.from.Replace(value, r.replacement, r.all)
			if requestprocessor.IsInvalidJavaReplacement(err) {
				break
			}
			if err != nil {
				return "", err
			}
			value = updated
		}
		if strings.ContainsAny(value, "/@") || javaBlank(value) {
			break
		}
		if r.lower {
			value = lowerEnglish(value)
		}
		return value, nil
	}
	return primary, nil
}
