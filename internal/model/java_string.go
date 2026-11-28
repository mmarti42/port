package model

import (
	"cmp"
	"github.com/mmarti42/port/internal/jtext"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// JavaBlank matches Apache Commons StringUtils.isBlank and Character.isWhitespace.
func JavaBlank(s string) bool {
	return strings.TrimFunc(s, func(r rune) bool {
		return r >= 0x1c && r <= 0x1f || unicode.IsSpace(r) && r != 0x85 && r != 0xa0 && r != 0x2007 && r != 0x202f
	}) == ""
}

// JavaTrim removes the leading and trailing characters removed by String.trim().
func JavaTrim(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return r <= 0x20 })
}

// CompareJavaStrings orders valid UTF-8 names as Java String.compareTo orders
// UTF-16 code units. A surrogate pair sorts before the high BMP characters.
func CompareJavaStrings(a, b string) int {
	if !utf8.ValidString(a) || !utf8.ValidString(b) {
		return slices.Compare(jtext.Units(a), jtext.Units(b))
	}
	for len(a) > 0 && len(b) > 0 {
		x, n := utf8.DecodeRuneInString(a)
		y, m := utf8.DecodeRuneInString(b)
		if x != y {
			if x >= 0x10000 && y >= 0xe000 && y < 0x10000 {
				return -1
			}
			if y >= 0x10000 && x >= 0xe000 && x < 0x10000 {
				return 1
			}
			return cmp.Compare(x, y)
		}
		a, b = a[n:], b[m:]
	}
	return cmp.Compare(len(a), len(b))
}
