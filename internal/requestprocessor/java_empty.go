package requestprocessor

import (
	"github.com/mmarti42/port/internal/jtext"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/mmarti42/port/internal/requestprocessor/regexp2"
)

// Matcher.find resumes one UTF-16 unit after an empty hit. These standalone
// assertions can be evaluated at every such position, including inside a pair.
// Other expressions continue through the regular interpreter.
type assertionKind uint8

const (
	emptyExpression assertionKind = iota
	textAnchor
	wordAssertion
	characterLookahead
)

type javaZeroWidth struct {
	kind                         assertionKind
	whole, negative, unicodeWord bool
	set                          runeSet
}

func compileZeroWidth(pattern string, whole bool) *javaZeroWidth {
	var flags javaFlags
	// Accept bare and scoped flag groups around a single assertion. The full
	// pattern has already been validated by the ordinary Java syntax parser.
	for strings.HasPrefix(pattern, "(?") {
		n := 2
		for n < len(pattern) && strings.ContainsRune("cidmsuUx-", rune(pattern[n])) {
			n++
		}
		if n == len(pattern) || (pattern[n] != ')' && pattern[n] != ':') {
			break
		}
		if n > 2 {
			parser := patternParser{input: []rune(pattern[:n] + ")"), flags: flags}
			if _, err := parser.atom(); err != nil {
				return nil
			}
			flags = parser.flags
		}
		if pattern[n] == ':' {
			if !strings.HasSuffix(pattern, ")") {
				return nil
			}
			pattern = pattern[:len(pattern)-1]
		}
		pattern = pattern[n+1:]
	}
	plan := &javaZeroWidth{whole: whole}
	switch pattern {
	case "":
		plan.kind = emptyExpression
	case "^", "$", `\A`, `\z`, `\Z`:
		plan.kind = textAnchor
	case `\b`, `\B`:
		plan.kind, plan.negative, plan.unicodeWord = wordAssertion, pattern == `\B`, flags.unicodeClass
	default:
		if len(pattern) < 5 || (!strings.HasPrefix(pattern, "(?=") && !strings.HasPrefix(pattern, "(?!")) || !strings.HasSuffix(pattern, ")") {
			return nil
		}
		body := pattern[3 : len(pattern)-1]
		if len([]rune(body)) != 1 {
			return nil
		}
		parser := patternParser{input: []rune(body), flags: flags}
		atom, err := parser.atom()
		if err != nil || parser.index != len(parser.input) {
			return nil
		}
		switch {
		case atom.literal != nil && *atom.literal <= 0xffff:
			plan.set = foldLiteral(*atom.literal, flags, false)
		case body == ".":
			plan.set = atom.set
		default:
			return nil
		}
		plan.kind, plan.negative = characterLookahead, pattern[2] == '!'
	}
	return plan
}

type wordCategories struct{ letterDigit, nonspacingMark, unicodeWord runeSet }

var wordSets = sync.OnceValue(func() wordCategories {
	return wordCategories{mustSet("p:LD"), mustSet("p:Mn"), mustSet("u:WORD")}
})

// JavaWordBoundaries returns the UTF-16 offsets of the JDK 17 default \b
// assertion, also used by Ranger's script MacroProcessor.
func JavaWordBoundaries(units []uint16) []int {
	return (&javaZeroWidth{}).wordPositions(units, false)
}

func javaCodePoint(units []uint16, pos int) rune {
	c := rune(units[pos])
	if c >= 0xd800 && c <= 0xdbff && pos+1 < len(units) && units[pos+1] >= 0xdc00 && units[pos+1] <= 0xdfff {
		return utf16.DecodeRune(c, rune(units[pos+1]))
	}
	return c
}

// At the low half of a pair, Java's codePointAt returns that unit alone.
// Pattern.hasBaseCharacter also decrements its input index by one *unit*.
func (plan *javaZeroWidth) wordPositions(units []uint16, first bool) []int {
	sets := wordSets()
	word := func(cp rune) bool {
		if plan.unicodeWord {
			return sets.unicodeWord.contains(cp)
		}
		return cp == '_' || sets.letterDigit.contains(cp)
	}
	var positions []int
	previousWord, previousBase := false, false
	for i := 0; i <= len(units); i++ {
		right, base := false, false
		if i < len(units) {
			cp := javaCodePoint(units, i)
			base = sets.letterDigit.contains(cp) || sets.nonspacingMark.contains(cp) && previousBase
			right = word(cp) || sets.nonspacingMark.contains(cp) && base
		}
		if (previousWord != right) != plan.negative {
			positions = append(positions, i)
			if first {
				break
			}
		}
		if i < len(units) {
			before := rune(units[i])
			if before >= 0xdc00 && before <= 0xdfff && i > 0 {
				before = javaCodePoint(units, i-1)
			}
			previousWord = word(before) || sets.nonspacingMark.contains(before) && base
		}
		previousBase = base
	}
	return positions
}

func (rule replacementRule) zeroPositions(value string, first bool) ([]uint16, []int, error) {
	units := utf16.Encode([]rune(value))
	plan := rule.zeroWidth
	if plan.whole && len(units) > 0 {
		return units, nil, nil
	}
	if plan.kind == wordAssertion {
		return units, plan.wordPositions(units, first), nil
	}
	var positions []int
	if plan.kind == textAnchor {
		// Line and input anchors never occur inside a surrogate pair.
		offsets := []int{0}
		for _, cp := range value {
			offsets = append(offsets, offsets[len(offsets)-1]+utf16.RuneLen(cp))
		}
		match, err := rule.regex.FindStringMatch(value)
		for match != nil && err == nil {
			positions = append(positions, offsets[match.Index])
			if first {
				break
			}
			match, err = rule.regex.FindNextMatch(match)
		}
		return units, positions, err
	}
	for i := 0; i <= len(units); i++ {
		if plan.kind == emptyExpression || (i < len(units) && plan.set.contains(javaCodePoint(units, i))) != plan.negative {
			positions = append(positions, i)
			if first {
				break
			}
		}
	}
	return units, positions, nil
}

var emptyAssertionMatch = sync.OnceValue(func() *regexp2.Match {
	match, _ := regexp2.MustCompile("", 0).FindStringMatch("")
	return match
})

func (rule replacementRule) replaceUTF16Assertions(value string, all bool, trace ...*bool) (string, error) {
	units, positions, err := rule.zeroPositions(value, !all)
	if err != nil || len(positions) == 0 {
		return value, err
	}
	replacementMatched(trace)
	insert, err := javaReplacement(rule.replacement, emptyAssertionMatch(), nil, 0)
	if err != nil || insert == "" {
		return value, err
	}
	insertUnits := utf16.Encode([]rune(insert))
	result := make([]uint16, 0, len(units))
	start := 0
	for _, at := range positions {
		result = append(result, units[start:at]...)
		result = append(result, insertUnits...)
		start = at
	}
	return jtext.FromUnits(append(result, units[start:]...)), nil
}
