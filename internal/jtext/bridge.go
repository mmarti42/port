package jtext

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Projections through encoding/json may contain arbitrary user keys. Shield
// escapes its own sentinel even when supplied as ordinary text. The reversible
// projection is used only across a single standard-library decode/encode call;
// the marker is never kept in a principal, service snapshot or HTTP response.
const marker = '\ufdd0'
const first = rune(0xe000)

func Shield(s string) string {
	if utf8.ValidString(s) && !strings.ContainsRune(s, marker) {
		return s
	}
	var b strings.Builder
	for len(s) > 0 {
		cp, n := CodePoint(s)
		if cp == marker {
			b.WriteRune(marker)
			b.WriteRune(marker)
		} else if utf16.IsSurrogate(cp) {
			b.WriteRune(marker)
			b.WriteRune(first + cp - 0xd800)
		} else {
			b.WriteRune(cp)
		}
		s = s[n:]
	}
	return b.String()
}
func Unshield(s string) string {
	if !strings.ContainsRune(s, marker) {
		return s
	}
	var b strings.Builder
	for len(s) > 0 {
		cp, n := utf8.DecodeRuneInString(s)
		s = s[n:]
		if cp == marker && len(s) != 0 {
			next, k := utf8.DecodeRuneInString(s)
			if next == marker {
				s = s[k:]
			} else if next >= first && next < first+2048 {
				s = s[k:]
				cp = 0xd800 + next - first
			}
		}
		appendPoint(&b, cp)
	}
	return b.String()
}

func ShieldJSON(raw []byte) ([]byte, error)   { return wire(raw, true) }
func UnshieldJSON(raw []byte) ([]byte, error) { return wire(raw, false) }

func wire(raw []byte, shield bool) ([]byte, error) {
	if !bytes.Contains(raw, []byte("\\u")) && !bytes.Contains(raw, []byte(string(marker))) {
		return raw, nil
	}
	var out []byte
	copied := 0
	for i := 0; i < len(raw); {
		if raw[i] != '"' {
			i++
			continue
		}
		start := i
		i++
		for i < len(raw) && raw[i] != '"' {
			if raw[i] == '\\' {
				i++
			}
			i++
		}
		if i >= len(raw) {
			break
		} // Preserve structural errors for the caller's JSON parser.
		i++
		token := raw[start:i]
		if !bytes.Contains(token, []byte("\\u")) && !bytes.Contains(token, []byte(string(marker))) {
			continue
		}
		val, err := Unquote(token)
		if err != nil {
			return nil, err
		}
		var mapped string
		if shield {
			mapped = Shield(val)
		} else {
			mapped = Unshield(val)
		}
		if val == mapped {
			continue
		}
		var quoted []byte
		if shield {
			quoted, err = json.Marshal(mapped)
		} else {
			quoted, err = Quote(mapped)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, raw[copied:start]...)
		out = append(out, quoted...)
		copied = i
	}
	if copied == 0 {
		return raw, nil
	}
	return append(out, raw[copied:]...), nil
}
