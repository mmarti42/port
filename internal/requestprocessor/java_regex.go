package requestprocessor

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/requestprocessor/regexp2"
)

func compileJavaRule(pattern string, whole bool) (replacementRule, error) {
	return compileRuleWithUnitInput(pattern, whole, false)
}

func compileRuleWithUnitInput(pattern string, whole, wantUnits bool) (replacementRule, error) {
	standaloneBoundary := pattern == "\\b{g}"
	sourcePattern := pattern
	if standaloneBoundary {
		// The first find is always the empty match at the beginning. Subsequent
		// replacements are handled by replaceGraphemeBoundaries.
		sourcePattern = "^"
	}
	source, parser, err := javaPattern(sourcePattern)
	if err != nil {
		return replacementRule{}, err
	}
	var leaf *canonicalLeaf
	if !whole && parser.canonicalSurrogates && parser.canonicalVersion == 1 && parser.groups == 0 {
		leaf = parser.standaloneCanonical(pattern, source)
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
	re.JavaPreviousMatchEnd = true
	configureGraphemeBoundary(re, parser, whole)
	re.SetLookbehindEnds(parser.lookbehindEnds)
	re.SetLookbehindWindows(parser.lookbehindWindows, 0)
	var utf16Regex *regexp2.Regexp
	needUnits := parser.utf16Lookbehind || parser.isolatedSurrogates
	canUseUnits := !standaloneBoundary && !parser.unitUnsupported
	// Search for a grapheme may retry at a low surrogate after the previous
	// candidate failed. The unit parser also preserves JDK StartS for patterns
	// whose other nodes advance failed searches by code point.
	needUnits = needUnits || canUseUnits && (parser.previousMatchEnd || parser.graphemeVersion > 0 || parser.compoundBoundary)
	canonicalSearch := !whole && parser.canonicalSurrogates && leaf == nil
	needUnits = needUnits || canonicalSearch && canUseUnits
	if (needUnits || wantUnits) && canUseUnits {
		unitsParser := &patternParser{input: parser.input, names: make(map[string]int), unicodeBackrefs: parser.unicodeBackrefs, utf16Mode: true, trackGraphemeState: parser.compoundBoundary}
		unitExpr, parseErr := unitsParser.expression(false)
		if parseErr != nil {
			return replacementRule{}, parseErr
		}
		if whole {
			unitExpr = "\\A(?:" + unitExpr + ")\\z"
		}
		utf16Regex, err = regexp2.Compile(unitExpr, regexp2.None)
		if err != nil {
			return replacementRule{}, err
		}
		// Pattern.compile also scans the source itself. A literal supplementary
		// character sets hasSupplementary before canonical classes are parsed.
		if unitsParser.codePointSearch || parser.canonicalVersion > 0 && strings.IndexFunc(pattern, requiresSupplementaryNode) >= 0 {
			utf16Regex.UTF16SurrogateBase = surrogateBase
		}
		utf16Regex.MatchTimeout = time.Second
		utf16Regex.CaseInsensitiveBackref = compareJavaUnitBackreference
		utf16Regex.JavaPreviousMatchEnd = true
		configureGraphemeBoundary(utf16Regex, unitsParser, whole)
		utf16Regex.SetLookbehindEnds(unitsParser.lookbehindEnds)
		utf16Regex.SetLookbehindWindows(unitsParser.lookbehindWindows, surrogateBase)
	}
	var zeroWidth *javaZeroWidth
	if !standaloneBoundary && parser.groups == 0 {
		zeroWidth = compileZeroWidth(pattern, whole)
	}
	checkSearch := !canUseUnits && (parser.graphemeVersion > 0 || canonicalSearch)
	return replacementRule{whole: whole, pattern: pattern, regex: re, utf16Regex: utf16Regex, names: parser.names, groups: parser.groups, bmpBoundary: parser.bmpBoundary, needsUTF16Input: needUnits, zeroWidth: zeroWidth, canonicalLeaf: leaf, graphemeBoundary: standaloneBoundary && !whole, graphemeSearch: checkSearch && !whole}, nil
}

// Compile lazily when a match must start or end at an individual UTF-16 unit.
func (r replacementRule) withUnitMatcher() (replacementRule, error) {
	if r.utf16Regex != nil {
		return r, nil
	}
	compiled, err := compileRuleWithUnitInput(r.pattern, r.whole, true)
	if err != nil {
		return replacementRule{}, err
	}
	if compiled.utf16Regex == nil {
		return replacementRule{}, fmt.Errorf("%w: Java pattern %q requires individual UTF-16 units", ErrUnsupportedRegex, r.pattern)
	}
	compiled.replacement = r.replacement
	return compiled, nil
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
	if !utf8.ValidString(value) && jtext.Valid(value) {
		r, err := p.rule.withUnitMatcher()
		if err != nil {
			return false, err
		}
		_, units := lookbehindUnits(value)
		return r.utf16Regex.MatchRunes(units)
	}
	nonBMP, err := p.rule.validateInput(value)
	if err != nil {
		return false, err
	}
	if nonBMP && p.rule.needsUTF16Input && p.rule.utf16Regex != nil {
		_, units := lookbehindUnits(value)
		return p.rule.utf16Regex.MatchRunes(units)
	}
	if p.rule.zeroWidth != nil && nonBMP {
		_, positions, err := p.rule.zeroPositions(value, true)
		return len(positions) != 0, err
	}
	if p.rule.canonicalLeaf != nil && nonBMP {
		_, hits := p.rule.canonicalLeaf.search(value, true)
		return len(hits) > 0, nil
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
	if !utf8.ValidString(value) && jtext.Valid(value) {
		r, err := p.rule.withUnitMatcher()
		if err != nil {
			return "", false, err
		}
		raw, units := lookbehindUnits(value)
		hit, err := r.utf16Regex.FindRunesMatch(units)
		if err != nil || hit == nil {
			return "", false, err
		}
		return jtext.FromUnits(raw[hit.Index : hit.Index+hit.Length]), true, nil
	}
	nonBMP, err := p.rule.validateInput(value)
	if err != nil {
		return "", false, err
	}
	if nonBMP && p.rule.needsUTF16Input && p.rule.utf16Regex != nil {
		raw, units := lookbehindUnits(value)
		hit, err := p.rule.utf16Regex.FindRunesMatch(units)
		if err != nil || hit == nil {
			return "", false, err
		}
		return jtext.FromUnits(raw[hit.Index : hit.Index+hit.Length]), true, nil
	}
	if p.rule.zeroWidth != nil && nonBMP {
		_, positions, err := p.rule.zeroPositions(value, true)
		return "", len(positions) != 0, err
	}
	if p.rule.canonicalLeaf != nil && nonBMP {
		units, hits := p.rule.canonicalLeaf.search(value, true)
		if len(hits) == 0 {
			return "", false, nil
		}
		hit := hits[0]
		return jtext.FromUnits(units[hit.from:hit.to]), true, nil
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
