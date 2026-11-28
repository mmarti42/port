package requestprocessor

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mmarti42/port/internal/requestprocessor/regexp2"
)

// RegEx.java parses substitution entries with Matcher.find, retains insertion
// order for duplicate patterns, and always calls replaceAll (g is ignored).
// Java replacement syntax is implemented separately from .NET replacement
// syntax: $0/$1/${name} and backslash escaping have different meanings there.
type mapper struct{ rules []replacementRule }
type replacementRule struct {
	pattern                          string
	replacement                      string
	regex, utf16Regex                *regexp2.Regexp
	names                            map[string]int
	groups                           int
	invalid                          bool
	bmpBoundary                      bool
	needsUTF16Input                  bool
	zeroWidth                        *javaZeroWidth
	canonicalLeaf                    *canonicalLeaf
	graphemeBoundary, graphemeSearch bool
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
	parserSource, _, err := javaPattern("s" + separator + "([^" + separator + "]*)" + separator + "([^" + separator + "]*)" + separator + "(g)?")
	if err != nil {
		if errors.Is(err, ErrUnsupportedRegex) {
			return nil, err
		}
		return result, nil
	}
	parser, err := regexp2.Compile(parserSource, regexp2.None)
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
	parser.CaseInsensitiveBackref = compareJavaBackreference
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
	mayHaveUnpaired := false
	for index := range result.rules {
		rule := &result.rules[index]
		compiled, err := compileRuleWithUnitInput(rule.pattern, false, mayHaveUnpaired)
		if errors.Is(err, ErrUnsupportedRegex) {
			return nil, fmt.Errorf("name mapping pattern %q: %w", rule.pattern, err)
		}
		if err != nil {
			rule.invalid = true
			continue
		}
		mayHaveUnpaired = mayHaveUnpaired || compiled.zeroWidth != nil || compiled.canonicalLeaf != nil || compiled.needsUTF16Input
		compiled.replacement = rule.replacement
		*rule = compiled
	}
	return result, nil
}

func (m *mapper) transform(value string) (string, error) {
	var pending *unpairedResult
	for _, rule := range m.rules {
		if rule.invalid {
			break
		}
		var updated string
		var err error
		if pending != nil {
			if rule.utf16Regex == nil {
				return "", fmt.Errorf("%w: cannot run next name mapping pattern %q on an intermediate unpaired surrogate", ErrUnsupportedRegex, rule.pattern)
			}
			var units []uint16
			units, err = rule.replaceUnits(pending.units, true)
			if err == nil {
				updated, err = checkedUTF16(units)
			}
		} else {
			updated, err = rule.replaceAll(value)
		}
		if err != nil {
			var orphan *unpairedResult
			if errors.As(err, &orphan) {
				pending = orphan
				continue
			}
			if errors.Is(err, errReplacement) || errors.Is(err, errJavaRefBounds) {
				break
			}
			return "", fmt.Errorf("name mapping regex execution: %w", err)
		}
		value = updated
		pending = nil
	}
	if pending != nil {
		return "", pending
	}
	return value, nil
}

var errReplacement = errors.New("invalid Java replacement")

func (rule replacementRule) replaceAll(value string) (string, error) {
	return rule.replace(value, true)
}

func (rule replacementRule) validateInput(value string) (bool, error) {
	if !utf8.ValidString(value) {
		return false, fmt.Errorf("%w: non-Unicode input string", ErrUnsupportedRegex)
	}
	nonBMP := false
	for _, cp := range value {
		if cp > 0xffff {
			nonBMP = true
		}
	}
	if rule.bmpBoundary && nonBMP && rule.zeroWidth == nil {
		return false, fmt.Errorf("%w: UTF-16 non-boundary on supplementary input", ErrUnsupportedRegex)
	}
	if rule.needsUTF16Input && nonBMP && rule.utf16Regex == nil {
		return false, fmt.Errorf("%w: Java matching at individual UTF-16 units is unavailable for this compound pattern", ErrUnsupportedRegex)
	}
	return nonBMP, nil
}

func (rule replacementRule) replace(value string, all bool) (string, error) {
	nonBMP, err := rule.validateInput(value)
	if err != nil {
		return "", err
	}
	if nonBMP && rule.needsUTF16Input && rule.utf16Regex != nil {
		return rule.replaceLookbehindUTF16(value, all)
	}
	if rule.graphemeBoundary {
		return rule.replaceGraphemeBoundaries(value, all)
	}
	if nonBMP && rule.zeroWidth != nil {
		return rule.replaceUTF16Assertions(value, all)
	}
	if nonBMP && rule.canonicalLeaf != nil {
		return rule.canonicalLeaf.replace(value, rule.replacement, all)
	}
	match, err := rule.regex.FindStringMatch(value)
	if err != nil {
		return "", err
	}
	if match == nil && !rule.graphemeSearch {
		return value, nil
	}
	runes := []rune(value)
	var result strings.Builder
	last := 0
	for {
		if rule.graphemeSearch && nonBMP {
			if err := rule.checkGraphemeSearch(runes, last, match); err != nil {
				return "", err
			}
		}
		if match == nil {
			break
		}
		if all && match.Length == 0 && nonBMP && rule.replacement != "" {
			return "", fmt.Errorf("%w: UTF-16 empty-match advancement on supplementary input", ErrUnsupportedRegex)
		}
		expanded, err := javaReplacement(rule.replacement, match, rule.names, rule.groups)
		if err != nil {
			return "", err
		}
		result.WriteString(string(runes[last:match.Index]))
		result.WriteString(expanded)
		last = match.Index + match.Length
		if !all {
			break
		}
		match, err = rule.regex.FindNextMatch(match)
		if err != nil {
			return "", err
		}
	}
	result.WriteString(string(runes[last:]))
	return result.String(), nil
}

func javaReplacement(text string, match *regexp2.Match, names map[string]int, count int) (string, error) {
	if !strings.ContainsAny(text, `\$`) {
		return text, nil
	}
	var result strings.Builder
	err := emitJavaReplacement(text, names, count, func(s string) { result.WriteString(s) }, func(group int) bool {
		capture := match.GroupByNumber(group)
		if capture == nil {
			return false
		}
		result.WriteString(capture.String())
		return true
	})
	if err != nil {
		return "", err
	}
	return result.String(), nil
}

func emitJavaReplacement(text string, names map[string]int, count int, writeLiteral func(string), writeGroup func(int) bool) error {
	var literal strings.Builder

	for index := 0; index < len(text); index++ {
		switch text[index] {
		case '\\':
			index++
			if index == len(text) {
				return errReplacement
			}
			literal.WriteByte(text[index])
		case '$':
			index++
			if index == len(text) {
				return errReplacement
			}
			group := -1
			if text[index] == '{' {
				end := strings.IndexByte(text[index+1:], '}')
				if end < 0 {
					return errReplacement
				}
				name := text[index+1 : index+1+end]
				var ok bool
				group, ok = names[name]
				if !ok {
					return errReplacement
				}
				index += end + 1
			} else {
				if text[index] < '0' || text[index] > '9' {
					return errReplacement
				}
				group = int(text[index] - '0')
				if group > count {
					return errReplacement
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
			writeLiteral(literal.String())
			literal.Reset()
			if !writeGroup(group) {
				return errReplacement
			}
		default:
			literal.WriteByte(text[index])
		}
	}
	writeLiteral(literal.String())
	return nil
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
