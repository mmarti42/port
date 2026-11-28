package requestprocessor

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

const unicodeBackrefPrefix = "JavaUnicodeRef"

func unicodeRefName(number int) string { return unicodeBackrefPrefix + strconv.Itoa(number) }

func (p *patternParser) backreference(number int) patternAtom {
	ref := "\\" + strconv.Itoa(number)
	if p.flags.insensitive {
		if p.flags.unicodeCase {
			p.unicodeBackrefs[number] = true
			ref = "\\k<" + unicodeRefName(number) + ">"
		}
		ref = "(?i:" + ref + ")"
	}
	return patternAtom{regex: ref, width: lookWidth{invalid: true}}
}

// A raw Pattern operation raises StringIndexOutOfBoundsException. Ranger
// RegEx catches this exception, stops the rule sequence and returns the
// string produced by earlier replacements.
var errJavaRefBounds = errors.New("Java case-insensitive backreference read beyond the UTF-16 input")

func equalRefCharacter(a, b rune, unicodeCase bool) bool {
	if a == b {
		return true
	}
	if !unicodeCase {
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		return a == b
	}
	table := unicode17().mappings
	x, ok := table[a]
	if !ok {
		x = [2]rune{a, a}
	}
	y, ok := table[b]
	if !ok {
		y = [2]rune{b, b}
	}
	return x[0] == y[0] || x[1] == y[1]
}

// OpenJDK 17 CIBackRef counts comparison iterations in UTF-16 units of the
// saved group, but advances both cursors by one code point per iteration.
// For supplementary captures it can compare PAST the capture, then advance
// the match by the original UTF-16 length. Preserve these distinct bounds.
func compareJavaBackreference(group string, text []rune, start, length, pos int) (int, bool, error) {
	units := 0
	for _, c := range text[start : start+length] {
		units += utf16.RuneLen(c)
	}
	end, remaining := pos, units
	for end < len(text) && remaining > 0 {
		remaining -= utf16.RuneLen(text[end])
		end++
	}
	if remaining > 0 {
		return pos, false, nil
	}
	unicodeCase := strings.HasPrefix(group, unicodeBackrefPrefix)
	for i := 0; i < units; i++ {
		if start+i >= len(text) || pos+i >= len(text) {
			return pos, false, errJavaRefBounds
		}
		if !equalRefCharacter(text[start+i], text[pos+i], unicodeCase) {
			return pos, false, nil
		}
	}
	if remaining < 0 {
		return pos, false, fmt.Errorf("%w: Java case-insensitive reference ends within a surrogate pair", ErrUnsupportedRegex)
	}
	return end, true, nil
}
