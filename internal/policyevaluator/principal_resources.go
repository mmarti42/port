package policyevaluator

import (
	"errors"
	"strings"
	"unicode/utf16"

	"github.com/mmarti42/port/internal/jtext"
)

// Native regexp accepts scalar values. Map only unpaired Java chars to private
// code points absent from both strings. The same mapping applies to the pattern
// and value, including case-insensitive lookup. It never leaves this comparison.
func matchableJavaStrings(text, pattern string) (string, string, error) {
	used := map[rune]bool{}
	mapping := map[rune]rune{}
	for _, s := range []string{text, pattern} {
		for len(s) > 0 {
			cp, n := jtext.CodePoint(s)
			s = s[n:]
			if cp >= 0xf0000 || utf16.IsSurrogate(cp) {
				used[cp] = true
			}
		}
	}
	next := rune(0xf0000)
	for cp := range used {
		if !utf16.IsSurrogate(cp) {
			continue
		}
		for next <= 0x10fffd && (used[next] || next&0xffff >= 0xfffe) {
			next++
		}
		if next > 0x10fffd {
			return "", "", errors.New("no unused private-use code point for UTF-16 resource comparison")
		}
		mapping[cp] = next
		next++
	}
	lift := func(s string) string {
		var b strings.Builder
		for len(s) > 0 {
			cp, n := jtext.CodePoint(s)
			s = s[n:]
			if projected, ok := mapping[cp]; ok {
				cp = projected
			}
			b.WriteRune(cp)
		}
		return b.String()
	}
	return lift(text), lift(pattern), nil
}
