package requestprocessor

import (
	"github.com/mmarti42/port/internal/jtext"
	"strings"
	"unicode/utf16"
)

func requiresSupplementaryNode(cp rune) bool {
	return cp >= 0xd800 && cp <= 0xdfff || cp > 0xffff
}

// A literal supplementary character selects BehindS for any enclosing
// lookbehind. This unit program implements ordinary Behind. Regex escapes
// and canonical atoms with special matching rules are tracked by the parser.
func canRenderLookbehindUTF16(pattern string) bool {
	return strings.IndexFunc(pattern, func(cp rune) bool { return cp > 0xffff }) < 0
}

// regexp2/syntax interns charsets using a UTF-8 key. Two different sets
// of invalid runes would share the replacement-character key. This bijection
// keeps each UTF-16 unit distinct in the private runner; UTF-16 input never
// contains an actual code point above 0xffff at this level.
const surrogateBase rune = 0xf0000

func encodedUnitSet(set runeSet) string {
	ordinary := intersect(set, union(span(0, 0xd7ff), span(0xe000, 0xffff)))
	for _, r := range intersect(set, span(0xd800, 0xdfff)) {
		ordinary = append(ordinary, runeSpan{surrogateBase + r.lo - 0xd800, surrogateBase + r.hi - 0xd800})
	}
	return ordinary.regex()
}

func (p *patternParser) renderSet(set runeSet) string {
	if !p.utf16Mode || len(set) == 0 || set[len(set)-1].hi < 0xd800 {
		return set.regex()
	}
	// Forward Java character predicates call codePointAt. A low surrogate
	// reached by starting a lookbehind inside a pair is a single value.
	var choices []string
	if bmp := intersect(set, union(span(0, 0xd7ff), span(0xdc00, 0xffff))); len(bmp) > 0 {
		choices = append(choices, encodedUnitSet(bmp))
	}
	if high := intersect(set, span(0xd800, 0xdbff)); len(high) > 0 {
		choices = append(choices, encodedUnitSet(high)+"(?!"+encodedUnitSet(span(0xdc00, 0xdfff))+")")
	}
	for _, s := range intersect(set, span(0x10000, 0x10ffff)) {
		h1, l1 := utf16.EncodeRune(s.lo)
		h2, l2 := utf16.EncodeRune(s.hi)
		if h1 == h2 {
			choices = append(choices, encodedUnitSet(span(h1, h1))+encodedUnitSet(span(l1, l2)))
			continue
		}
		if l1 != 0xdc00 {
			choices = append(choices, encodedUnitSet(span(h1, h1))+encodedUnitSet(span(l1, 0xdfff)))
			h1++
		}
		if l2 != 0xdfff {
			choices = append(choices, encodedUnitSet(span(h2, h2))+encodedUnitSet(span(0xdc00, l2)))
			h2--
		}
		if h1 <= h2 {
			choices = append(choices, encodedUnitSet(span(h1, h2))+encodedUnitSet(span(0xdc00, 0xdfff)))
		}
	}
	return "(?:" + strings.Join(choices, "|") + ")"
}

func lookbehindUnits(value string) ([]uint16, []rune) {
	raw := jtext.Units(value)
	return raw, widenUnits(raw)
}
func widenUnits(raw []uint16) []rune {
	input := make([]rune, len(raw))
	for i, unit := range raw {
		input[i] = rune(unit)
		if unit >= 0xd800 && unit <= 0xdfff {
			input[i] = surrogateBase + rune(unit) - 0xd800
		}
	}
	return input
}

func (rule replacementRule) replaceLookbehindUTF16(value string, all bool, trace ...*bool) (string, error) {
	raw := jtext.Units(value)
	out, err := rule.replaceUnits(raw, all, trace...)
	if err != nil {
		return "", err
	}
	return jtext.FromUnits(out), nil
}

func (rule replacementRule) replaceUnits(raw []uint16, all bool, trace ...*bool) ([]uint16, error) {
	input := widenUnits(raw)
	re := rule.utf16Regex
	hit, err := re.FindRunesMatch(input)
	if err != nil || hit == nil {
		return raw, err
	}
	replacementMatched(trace)
	var out []uint16
	last := 0
	for hit != nil {
		out = append(out, raw[last:hit.Index]...)
		err := emitJavaReplacement(rule.replacement, rule.names, rule.groups, func(s string) {
			out = append(out, jtext.Units(s)...)
		}, func(group int) bool {
			g := hit.GroupByNumber(group)
			if g == nil {
				return false
			}
			out = append(out, raw[g.Index:g.Index+g.Length]...)
			return true
		})
		if err != nil {
			return nil, err
		}
		last = hit.Index + hit.Length
		if !all {
			break
		}
		hit, err = re.FindNextMatch(hit)
		if err != nil {
			return nil, err
		}
	}
	return append(out, raw[last:]...), nil
}
