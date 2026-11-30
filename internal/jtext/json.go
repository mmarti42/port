package jtext

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// String and Names are wire types used at the principal-bearing fields.
type String string
type Names []string

// OptionalString preserves the difference between a missing and an explicitly
// empty Java String when serializing a request.
func OptionalString(value string, specified bool) *String {
	if value == "" && !specified {
		return nil
	}
	text := String(value)
	return &text
}

func (s *String) UnmarshalJSON(raw []byte) error {
	val, err := Unquote(raw)
	if err == nil {
		*s = String(val)
	}
	return err
}
func (s String) MarshalJSON() ([]byte, error) { return Quote(string(s)) }
func (v *Names) UnmarshalJSON(raw []byte) error {
	var values []String
	if err := json.Unmarshal(raw, &values); err != nil {
		return err
	}
	if values == nil {
		*v = nil
		return nil
	}
	*v = make(Names, len(values))
	for i, s := range values {
		(*v)[i] = string(s)
	}
	return nil
}
func (v Names) MarshalJSON() ([]byte, error) {
	if v == nil {
		return []byte("null"), nil
	}
	values := make([]String, len(v))
	for i, s := range v {
		values[i] = String(s)
	}
	return json.Marshal(values)
}

const hex = "0123456789abcdef"

func unit(token []byte) (uint16, bool) {
	if len(token) < 6 || token[0] != '\\' || token[1] != 'u' {
		return 0, false
	}
	var val uint16
	for _, b := range token[2:6] {
		n := bytes.IndexByte([]byte(hex), b|0x20)
		if n < 0 {
			return 0, false
		}
		val = val<<4 | uint16(n)
	}
	return val, true
}

// Unquote delegates validation and all ordinary JSON escapes to encoding/json.
// Only the unmatched surrogate escapes require separate handling.
func Unquote(raw []byte) (string, error) {
	raw = bytes.TrimSpace(raw)
	var ordinary string
	if err := json.Unmarshal(raw, &ordinary); err != nil {
		return "", err
	}
	if !strings.ContainsRune(ordinary, utf8.RuneError) || !bytes.Contains(raw, []byte("\\u")) {
		return ordinary, nil
	}
	var out strings.Builder
	start := 1
	write := func(end int) {
		if end <= start {
			return
		}
		token := make([]byte, 0, 2+end-start)
		token = append(token, '"')
		token = append(token, raw[start:end]...)
		token = append(token, '"')
		var part string
		_ = json.Unmarshal(token, &part) // A slice spanning complete escapes of an already validated string.
		out.WriteString(part)
	}
	for i := 1; i < len(raw)-1; {
		if raw[i] != '\\' {
			i++
			continue
		}
		cp, ok := unit(raw[i:])
		if !ok {
			i += 2
			continue
		}
		if cp >= 0xd800 && cp <= 0xdbff {
			if next, ok := unit(raw[i+6:]); ok && next >= 0xdc00 && next <= 0xdfff {
				i += 12
				continue
			}
		}
		if cp >= 0xd800 && cp <= 0xdfff {
			write(i)
			appendPoint(&out, rune(cp))
			start = i + 6
		}
		i += 6
	}
	if start == 1 {
		return ordinary, nil
	}
	write(len(raw) - 1)
	return out.String(), nil
}

func Quote(s string) ([]byte, error) {
	if utf8.ValidString(s) {
		return json.Marshal(s)
	}
	if !Valid(s) {
		return nil, fmt.Errorf("invalid Java string encoding")
	}
	out := []byte{'"'}
	start := 0
	write := func(end int) {
		if end > start {
			encoded, _ := json.Marshal(s[start:end])
			out = append(out, encoded[1:len(encoded)-1]...)
		}
	}
	for i := 0; i < len(s); {
		cp, n := CodePoint(s[i:])
		if utf16.IsSurrogate(cp) {
			write(i)
			out = append(out, '\\', 'u', hex[cp>>12], hex[(cp>>8)&15], hex[(cp>>4)&15], hex[cp&15])
			start = i + n
		}
		i += n
	}
	write(len(s))
	out = append(out, '"')
	return out, nil
}
