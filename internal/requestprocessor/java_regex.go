package requestprocessor

import (
	"errors"
	"time"

	"github.com/mmarti42/port/internal/requestprocessor/regexp2"
)

func compileJavaRule(pattern string, whole bool) (replacementRule, error) {
	standaloneBoundary := pattern == "\\b{g}"
	sourcePattern := pattern
	if standaloneBoundary {
		// The first find is always the empty match at the beginning. Subsequent
		// replacements are handled by replaceGraphemeBoundaries.
		sourcePattern = "^"
	}
	source, names, groups, bmpBoundary, hasGrapheme, err := javaPattern(sourcePattern)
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
	re.CaseInsensitiveBackref = compareJavaBackreference
	var zeroWidth *javaZeroWidth
	if !standaloneBoundary && groups == 0 {
		zeroWidth = compileZeroWidth(pattern, whole)
	}
	return replacementRule{pattern: pattern, regex: re, names: names, groups: groups, bmpBoundary: bmpBoundary, zeroWidth: zeroWidth, graphemeBoundary: standaloneBoundary && !whole, graphemeSearch: hasGrapheme && !whole}, nil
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
	nonBMP, err := p.rule.validateInput(value)
	if err != nil {
		return false, err
	}
	if p.rule.zeroWidth != nil && nonBMP {
		_, positions, err := p.rule.zeroPositions(value, true)
		return len(positions) != 0, err
	}
	if !p.rule.graphemeSearch || !nonBMP {
		return p.rule.regex.MatchString(value)
	}
	match, err := p.rule.regex.FindStringMatch(value)
	if err == nil {
		err = p.rule.checkGraphemeSearch([]rune(value), 0, match)
	}
	return match != nil && err == nil, err
}

// Find returns the first matched substring, preserving the input's original
// characters. A successful empty match is distinct from no match.
func (p *JavaPattern) Find(value string) (string, bool, error) {
	nonBMP, err := p.rule.validateInput(value)
	if err != nil {
		return "", false, err
	}
	if p.rule.zeroWidth != nil && nonBMP {
		_, positions, err := p.rule.zeroPositions(value, true)
		return "", len(positions) != 0, err
	}
	match, err := p.rule.regex.FindStringMatch(value)
	if err == nil && p.rule.graphemeSearch && nonBMP {
		err = p.rule.checkGraphemeSearch([]rune(value), 0, match)
	}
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
