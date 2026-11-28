package requestprocessor

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/dlclark/regexp2"
)

// RegEx.java parses substitution entries with Matcher.find, retains insertion
// order for duplicate patterns, and always calls replaceAll (g is ignored).
// Java replacement syntax is implemented separately from .NET replacement
// syntax: $0/$1/${name} and backslash escaping have different meanings there.
type mapper struct{ rules []replacementRule }
type replacementRule struct {
	pattern     string
	replacement string
	regex       *regexp2.Regexp
	names       map[string]int
	groups      int
	invalid     bool
}

var ErrUnsupportedRegex = errors.New("unsupported Java regular-expression construct")

// Java's default $ and \Z treat CRLF as one terminator and also recognize
// standalone CR, NEL, LS and PS. .NET's default $ only special-cases LF.
const javaEnd = `(?=\z|(?:\r\n|(?<!\r)\n|[\r\x85\u2028\u2029])\z)`

func newMapper(handlerKey, base string, config map[string]*string) (*mapper, error) {
	handler := config[handlerKey]
	if handler == nil {
		return nil, nil
	}
	if *handler != RegexHandlerClass {
		return nil, fmt.Errorf("unsupported name mapping handler %q", *handler)
	}
	result := &mapper{}
	separator := "null" // String.format("%s", null), exactly as RegEx.init.
	if value := config[RegexSeparator]; value != nil {
		separator = *value
	}
	parser, err := regexp2.Compile("s"+separator+"([^"+separator+"]*)"+separator+"([^"+separator+"]*)"+separator+"(g)?", regexp2.ECMAScript)
	if err != nil {
		return result, nil
	} // RegEx.init catches malformed parser syntax.
	parser.MatchTimeout = time.Second
	var patterns []string
	if first := config[base]; first != nil {
		patterns = append(patterns, *first)
		for index := 1; ; index++ {
			value := config[base+"."+strconv.Itoa(index)]
			if value == nil {
				break
			}
			patterns = append(patterns, *value)
		}
	}
	indices := make(map[string]int)
	for _, entry := range patterns {
		match, err := parser.FindStringMatch(entry)
		if err != nil {
			return nil, fmt.Errorf("parse name mapping rules: %w", err)
		}
		for match != nil {
			search, replacement := match.GroupByNumber(1), match.GroupByNumber(2)
			if search == nil || replacement == nil {
				break
			}
			pattern := search.String()
			if pattern != "" {
				if index, exists := indices[pattern]; exists {
					result.rules[index].replacement = replacement.String()
				} else {
					indices[pattern] = len(result.rules)
					result.rules = append(result.rules, replacementRule{pattern: pattern, replacement: replacement.String()})
				}
			}
			match, err = parser.FindNextMatch(match)
			if err != nil {
				return nil, fmt.Errorf("parse name mapping rules: %w", err)
			}
		}
	}
	for index := range result.rules {
		rule := &result.rules[index]
		translated, names, groups, err := javaPattern(rule.pattern)
		if errors.Is(err, ErrUnsupportedRegex) {
			return nil, fmt.Errorf("name mapping pattern %q: %w", rule.pattern, err)
		}
		if err != nil {
			rule.invalid = true
			continue
		}
		rule.names, rule.groups = names, groups
		rule.regex, err = regexp2.Compile(translated, regexp2.ECMAScript)
		if err != nil {
			rule.invalid = true
			continue
		}
		rule.regex.MatchTimeout = time.Second
	}
	return result, nil
}

func (m *mapper) transform(value string) (string, error) {
	for _, rule := range m.rules {
		if rule.invalid {
			return value, nil
		} // Java catches and stops at this rule.
		updated, err := rule.replaceAll(value)
		if err != nil {
			if errors.Is(err, errReplacement) {
				return value, nil
			}
			return "", fmt.Errorf("name mapping regex execution: %w", err)
		}
		value = updated
	}
	return value, nil
}

var errReplacement = errors.New("invalid Java replacement")

func (rule replacementRule) replaceAll(value string) (string, error) {
	match, err := rule.regex.FindStringMatch(value)
	if err != nil {
		return "", err
	}
	if match == nil {
		return value, nil
	}
	runes := []rune(value)
	var result strings.Builder
	last := 0
	for match != nil {
		expanded, err := javaReplacement(rule.replacement, match, rule.names, rule.groups)
		if err != nil {
			return "", err
		}
		result.WriteString(string(runes[last:match.Index]))
		result.WriteString(expanded)
		last = match.Index + match.Length
		match, err = rule.regex.FindNextMatch(match)
		if err != nil {
			return "", err
		}
	}
	result.WriteString(string(runes[last:]))
	return result.String(), nil
}

func javaReplacement(text string, match *regexp2.Match, names map[string]int, count int) (string, error) {
	var result strings.Builder
	for index := 0; index < len(text); index++ {
		switch text[index] {
		case '\\':
			index++
			if index == len(text) {
				return "", errReplacement
			}
			result.WriteByte(text[index])
		case '$':
			index++
			if index == len(text) {
				return "", errReplacement
			}
			group := -1
			if text[index] == '{' {
				end := strings.IndexByte(text[index+1:], '}')
				if end < 0 {
					return "", errReplacement
				}
				name := text[index+1 : index+1+end]
				var ok bool
				group, ok = names[name]
				if !ok {
					return "", errReplacement
				}
				index += end + 1
			} else {
				if text[index] < '0' || text[index] > '9' {
					return "", errReplacement
				}
				group = int(text[index] - '0')
				if group > count {
					return "", errReplacement
				}
				for index+1 < len(text) && text[index+1] >= '0' && text[index+1] <= '9' {
					candidate := group*10 + int(text[index+1]-'0')
					if candidate > count {
						break
					}
					group = candidate
					index++
				}
			}
			captured := match.GroupByNumber(group)
			if captured == nil {
				return "", errReplacement
			}
			result.WriteString(captured.String())
		default:
			result.WriteByte(text[index])
		}
	}
	return result.String(), nil
}

// Captures are explicitly numbered to retain Java's lexical numbering even
// when named and unnamed captures are mixed (.NET normally renumbers them).
// Unsupported valid Java constructs are rejected before snapshot publication;
// they are never silently interpreted with a different principal mapping.
func javaPattern(pattern string) (string, map[string]int, int, error) {
	var out strings.Builder
	names := make(map[string]int)
	groups := 0
	inClass, quoted, dotAll := false, false, false
	var dotStack []bool
	for index := 0; index < len(pattern); index++ {
		char := pattern[index]
		if quoted {
			if char == '\\' && index+1 < len(pattern) && pattern[index+1] == 'E' {
				quoted = false
				index++
				continue
			}
			if char >= 128 {
				out.WriteByte(char)
			} else if char == '#' {
				out.WriteString(`\#`)
			} else if strings.ContainsRune(" \t\n\r\v\f", rune(char)) {
				out.WriteString(fmt.Sprintf(`\x%02x`, char))
			} else {
				out.WriteString(regexp.QuoteMeta(string(char)))
			}
			continue
		}
		if char == '\\' && index+1 < len(pattern) {
			next := pattern[index+1]
			if next == 'x' && strings.HasPrefix(pattern[index+2:], "{") {
				return "", nil, 0, fmt.Errorf("%w: code-point hex escape", ErrUnsupportedRegex)
			}
			if next == 'u' && index+6 <= len(pattern) {
				if code, err := strconv.ParseUint(pattern[index+2:index+6], 16, 16); err == nil && code >= 0xd800 && code <= 0xdfff {
					return "", nil, 0, fmt.Errorf("%w: UTF-16 surrogate escape", ErrUnsupportedRegex)
				}
			}
			if next == 'b' || next == 'B' {
				return "", nil, 0, fmt.Errorf("%w: Unicode word boundary", ErrUnsupportedRegex)
			}
			if inClass && strings.ContainsRune("QhHvV", rune(next)) {
				return "", nil, 0, fmt.Errorf("%w: extended escape in character class", ErrUnsupportedRegex)
			}
			if inClass && strings.ContainsRune("RAGZz", rune(next)) {
				return "", nil, 0, fmt.Errorf("invalid Java regex escape in class \\%c", next)
			}
			if next >= '1' && next <= '9' {
				if inClass {
					return "", nil, 0, fmt.Errorf("invalid Java search backreference in class")
				}
				if index+2 < len(pattern) && pattern[index+2] >= '0' && pattern[index+2] <= '9' {
					return "", nil, 0, fmt.Errorf("%w: multi-digit search backreference", ErrUnsupportedRegex)
				}
				if int(next-'0') > groups {
					out.WriteString(`(?!)`)
				} else {
					out.WriteString(`(?:\` + string(next) + `)`)
				}
				index++
				continue
			}
			if next == 'Q' && !inClass {
				quoted = true
				index++
				continue
			}
			if next == 'k' && index+2 < len(pattern) && pattern[index+2] == '<' {
				end := strings.IndexByte(pattern[index+3:], '>')
				if end < 0 {
					return "", nil, 0, fmt.Errorf("invalid named back reference")
				}
				name := pattern[index+3 : index+3+end]
				number, ok := names[name]
				if !ok {
					return "", nil, 0, fmt.Errorf("unknown named group %q", name)
				}
				out.WriteString(`(?:\` + strconv.Itoa(number) + `)`)
				index += 3 + end
				continue
			}
			if next == 'k' {
				return "", nil, 0, fmt.Errorf("invalid Java named back reference")
			}
			if next == 'p' || next == 'P' {
				end := strings.IndexByte(pattern[index+2:], '}')
				if index+2 >= len(pattern) || pattern[index+2] != '{' || end < 0 {
					return "", nil, 0, fmt.Errorf("%w: character property syntax", ErrUnsupportedRegex)
				}
				name := pattern[index+3 : index+2+end]
				if !strings.Contains("|L|Lu|Ll|Lt|Lm|Lo|M|Mn|Mc|Me|N|Nd|Nl|No|P|Pc|Pd|Ps|Pe|Pi|Pf|Po|S|Sm|Sc|Sk|So|Z|Zs|Zl|Zp|C|Cc|Cf|Cs|Co|Cn|", "|"+name+"|") {
					return "", nil, 0, fmt.Errorf("%w: character property %q", ErrUnsupportedRegex, name)
				}
			}
			if next >= 'A' && next <= 'Z' || next >= 'a' && next <= 'z' {
				if !strings.ContainsRune("aefnrtcduDsSwWpPRAhHvVGZzxukQ", rune(next)) {
					return "", nil, 0, fmt.Errorf("invalid Java regex escape \\%c", next)
				}
			}
			if !inClass {
				switch next {
				case 'Z':
					out.WriteString(javaEnd)
					index++
					continue
				case 'R':
					out.WriteString(`(?:\r\n|[\n\v\f\r\x85\u2028\u2029])`)
					index++
					continue
				case 'h':
					out.WriteString(`[\t \u00a0\u1680\u180e\u2000-\u200a\u202f\u205f\u3000]`)
					index++
					continue
				case 'H':
					out.WriteString(`[^\t \u00a0\u1680\u180e\u2000-\u200a\u202f\u205f\u3000]`)
					index++
					continue
				case 'v':
					out.WriteString(`[\n\v\f\r\x85\u2028\u2029]`)
					index++
					continue
				case 'V':
					out.WriteString(`[^\n\v\f\r\x85\u2028\u2029]`)
					index++
					continue
				}
			}
			out.WriteByte(char)
			out.WriteByte(next)
			index++
			continue
		}
		if char == '[' {
			if inClass {
				return "", nil, 0, fmt.Errorf("%w: nested character class", ErrUnsupportedRegex)
			}
			inClass = true
			out.WriteByte(char)
			continue
		}
		if char == ']' && inClass {
			inClass = false
			out.WriteByte(char)
			continue
		}
		if inClass {
			if char == '&' && index+1 < len(pattern) && pattern[index+1] == '&' {
				return "", nil, 0, fmt.Errorf("%w: character-class intersection", ErrUnsupportedRegex)
			}
			out.WriteByte(char)
			continue
		}
		if (char == '*' || char == '+' || char == '?' || char == '}') && index+1 < len(pattern) && pattern[index+1] == '+' {
			return "", nil, 0, fmt.Errorf("%w: possessive quantifier", ErrUnsupportedRegex)
		}
		if char == '(' {
			if index+2 < len(pattern) && pattern[index+1] == '?' {
				start := index + 2
				end := start
				for end < len(pattern) && strings.ContainsRune("imsxduU-", rune(pattern[end])) {
					end++
				}
				if end > start && end < len(pattern) && (pattern[end] == ')' || pattern[end] == ':') {
					flags := pattern[start:end]
					if strings.ContainsAny(flags, "dimuxU") {
						return "", nil, 0, fmt.Errorf("%w: Java-specific regex flags %q", ErrUnsupportedRegex, flags)
					}
					previous := dotAll
					negative := false
					for _, flag := range flags {
						if flag == '-' {
							negative = true
						} else if flag == 's' {
							dotAll = !negative
						}
					}
					if pattern[end] == ':' {
						dotStack = append(dotStack, previous)
					}
					out.WriteString(pattern[index : end+1])
					index = end
					continue
				}
				if pattern[start] == '<' && start+1 < len(pattern) && pattern[start+1] != '=' && pattern[start+1] != '!' {
					end := strings.IndexByte(pattern[start+1:], '>')
					if end < 0 {
						return "", nil, 0, fmt.Errorf("invalid named group")
					}
					name := pattern[start+1 : start+1+end]
					if !validGroupName(name) {
						return "", nil, 0, fmt.Errorf("invalid named group %q", name)
					}
					if _, duplicate := names[name]; duplicate {
						return "", nil, 0, fmt.Errorf("duplicate named group %q", name)
					}
					groups++
					names[name] = groups
					dotStack = append(dotStack, dotAll)
					out.WriteString("(?<" + strconv.Itoa(groups) + ">")
					index = start + end + 1
					continue
				}
				if !strings.ContainsRune(":=!<>", rune(pattern[start])) {
					return "", nil, 0, fmt.Errorf("invalid Java group construct")
				}
				dotStack = append(dotStack, dotAll)
				out.WriteByte(char)
				continue
			}
			groups++
			dotStack = append(dotStack, dotAll)
			out.WriteString("(?<" + strconv.Itoa(groups) + ">")
			continue
		}
		if char == ')' && len(dotStack) > 0 {
			dotAll = dotStack[len(dotStack)-1]
			dotStack = dotStack[:len(dotStack)-1]
		}
		if char == '$' {
			out.WriteString(javaEnd)
		} else if char == '.' && !dotAll {
			out.WriteString(`[^\r\n\x85\u2028\u2029]`)
		} else {
			out.WriteByte(char)
		}
	}
	return out.String(), names, groups, nil
}

func validGroupName(name string) bool {
	if name == "" || name[0] < 'A' || name[0] > 'Z' && name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for _, char := range name {
		if !(char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || unicode.IsDigit(char) && char < 128) {
			return false
		}
	}
	return true
}
