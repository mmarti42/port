package requestprocessor

import (
	"errors"
	"time"

	"github.com/dlclark/regexp2"
)

func compileJavaRule(pattern string, whole bool) (replacementRule, error) {
	source, names, groups, asciiRefs, bmpBoundary, err := javaPattern(pattern)
	if err != nil {
		return replacementRule{}, err
	}
	if whole {
		source = `\A(?:` + source + `)\z`
	}
	re, err := regexp2.Compile(source, regexp2.None)
	if err != nil {
		return replacementRule{}, err
	}
	re.MatchTimeout = time.Second
	return replacementRule{pattern: pattern, regex: re, names: names, groups: groups, asciiBackrefs: asciiRefs, bmpBoundary: bmpBoundary}, nil
}

// JavaPattern compiles the same Java Pattern dialect as Ranger's name mapper.
// Whole-input matches, used by Hadoop auth_to_local, must anchor the engine
// itself so alternatives can backtrack to a longer match (a|ab on "ab").
type JavaPattern struct{ rule replacementRule }

func CompileJavaPattern(pattern string, wholeInput bool) (*JavaPattern, error) {
	rule, err := compileJavaRule(pattern, wholeInput)
	if err != nil {
		return nil, err
	}
	return &JavaPattern{rule: rule}, nil
}

func (p *JavaPattern) Matches(value string) (bool, error) {
	if _, err := p.rule.validateInput(value); err != nil {
		return false, err
	}
	return p.rule.regex.MatchString(value)
}

// Find returns the first matched substring, preserving the input's original
// characters. A successful empty match is distinct from no match.
func (p *JavaPattern) Find(value string) (string, bool, error) {
	if _, err := p.rule.validateInput(value); err != nil {
		return "", false, err
	}
	match, err := p.rule.regex.FindStringMatch(value)
	if err != nil || match == nil {
		return "", false, err
	}
	return match.String(), true, nil
}

func (p *JavaPattern) Replace(value, replacement string, all bool) (string, error) {
	rule := p.rule
	rule.replacement = replacement
	return rule.replace(value, all)
}

// IsInvalidJavaReplacement distinguishes malformed user-supplied replacement
// syntax from a matcher failure or an explicitly unsupported Java operation.
func IsInvalidJavaReplacement(err error) bool { return errors.Is(err, errReplacement) }
