// Package jtext preserves Java String identities at UTF-8 and JSON boundaries.
// Ordinary Unicode uses standard UTF-8. An unpaired UTF-16 surrogate uses its
// three-byte WTF-8 encoding internally and a \uXXXX escape in JSON.
package jtext

import (
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// CodePoint decodes a scalar or a single surrogate. Invalid bytes, other than
// the reserved surrogate triples, have the same result as utf8.DecodeRune.
func CodePoint(s string) (rune, int) {
	if len(s) >= 3 && s[0] == 0xed && s[1] >= 0xa0 && s[1] <= 0xbf && s[2]&0xc0 == 0x80 {
		return rune(s[0]&15)<<12 | rune(s[1]&63)<<6 | rune(s[2]&63), 3
	}
	return utf8.DecodeRuneInString(s)
}

func Valid(s string) bool {
	previousHigh := false
	for len(s) != 0 {
		cp, n := CodePoint(s)
		if (cp == utf8.RuneError && n == 1) || (previousHigh && cp >= 0xdc00 && cp <= 0xdfff) {
			return false
		}
		previousHigh = cp >= 0xd800 && cp <= 0xdbff
		s = s[n:]
	}
	return true
}

func HasUnpaired(s string) bool {
	for len(s) != 0 {
		cp, n := CodePoint(s)
		if utf16.IsSurrogate(cp) {
			return true
		}
		s = s[n:]
	}
	return false
}

func Units(s string) []uint16 {
	out := make([]uint16, 0, len(s))
	for len(s) != 0 {
		cp, n := CodePoint(s)
		if cp <= 0xffff {
			out = append(out, uint16(cp))
		} else {
			hi, lo := utf16.EncodeRune(cp)
			out = append(out, uint16(hi), uint16(lo))
		}
		s = s[n:]
	}
	return out
}

func appendPoint(out *strings.Builder, cp rune) {
	if utf16.IsSurrogate(cp) {
		out.WriteByte(byte(0xe0 | (cp >> 12)))
		out.WriteByte(byte(0x80 | ((cp >> 6) & 63)))
		out.WriteByte(byte(0x80 | (cp & 63)))
	} else {
		out.WriteRune(cp)
	}
}

func FromUnits(units []uint16) string {
	var out strings.Builder
	for i := 0; i < len(units); i++ {
		cp := rune(units[i])
		if cp >= 0xd800 && cp <= 0xdbff && i+1 < len(units) && units[i+1] >= 0xdc00 && units[i+1] <= 0xdfff {
			cp = utf16.DecodeRune(cp, rune(units[i+1]))
			i++
		}
		appendPoint(&out, cp)
	}
	return out.String()
}
