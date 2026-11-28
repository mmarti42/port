package requestprocessor

import "github.com/mmarti42/port/internal/jtext"

// EqualFoldJava compares Java strings with the simple case mappings of the
// pinned JDK. Character.toLowerCase(Character.toUpperCase(cp)) is recorded
// in the same Unicode tables used by the Java Pattern matcher.
func EqualFoldJava(a, b string) bool {
	for a != "" && b != "" {
		x, nx := jtext.CodePoint(a)
		y, ny := jtext.CodePoint(b)
		if x != y && foldJavaCodePoint(x) != foldJavaCodePoint(y) {
			return false
		}
		a, b = a[nx:], b[ny:]
	}
	return a == b
}

func foldJavaCodePoint(cp rune) rune {
	if cp < 128 {
		if cp >= 'A' && cp <= 'Z' {
			return cp + ('a' - 'A')
		}
		return cp
	}
	if mapped, found := unicode17().mappings[cp]; found {
		return mapped[1]
	}
	return cp
}
