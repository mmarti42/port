package model

import (
	"cmp"
	"unicode/utf8"
)

// CompareJavaStrings orders valid UTF-8 names as Java String.compareTo orders
// UTF-16 code units. A surrogate pair sorts before the high BMP characters.
func CompareJavaStrings(a, b string) int {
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
