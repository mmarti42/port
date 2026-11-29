package model

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"

	"github.com/mmarti42/port/internal/jtext"
)

type tagAuditMaps struct{ Attributes, Options json.RawMessage }

// Preserve the source key order before decoding the tag's maps into Go maps.
// RangerTag.dedupStrings rehashes their top-level entries in sized HashMaps.
// Nested option objects retain their Gson insertion order.
func (t *Tag) UnmarshalJSON(raw []byte) error {
	type plain Tag
	var parsed plain
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return err
	}
	var fields struct {
		tagAuditMaps
		Type jtext.String
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	*t = Tag(parsed)
	t.Type = string(fields.Type)
	t.auditFields = fields.tagAuditMaps
	return nil
}

// ForEval prepares the audit fields and an order-independent identity for the
// maps. The enricher adds the type, validity periods and match relationship.
func (t Tag) ForEval(dedup bool) (TagForEval, json.RawMessage, error) {
	result := TagForEval{Type: t.Type, Attributes: t.Attributes, Options: t.Options}
	fields, values, err := result.encodeAuditMaps(t.auditFields, dedup)
	if err != nil {
		return result, nil, err
	}
	result.auditFields = fields
	identity, err := json.Marshal(values)
	return result, identity, err
}

// AuditString returns the Jackson text contained in AuthzAuditEvent.tags.
// Periods control tag selection but RangerTagForEval excludes them from JSON.
func (t TagForEval) AuditString() string {
	fields := t.auditFields
	if fields == "" && (len(t.Attributes) != 0 || len(t.Options) != 0) {
		// Callers may supply an in-memory tag without a source JSON document.
		var err error
		fields, _, err = t.encodeAuditMaps(tagAuditMaps{}, true)
		if err != nil {
			return ""
		}
	}
	var b strings.Builder
	b.WriteByte('{')
	if t.Type != "" {
		b.WriteString(`"type":`)
		writeJacksonString(&b, t.Type)
	}
	if fields != "" {
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		b.WriteString(fields)
	}
	if t.MatchType != "" {
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		b.WriteString(`"matchType":`)
		writeJacksonString(&b, t.MatchType)
	}
	b.WriteByte('}')
	return b.String()
}

func (t TagForEval) encodeAuditMaps(raw tagAuditMaps, dedup bool) (string, map[string]any, error) {
	var err error
	if len(raw.Attributes) == 0 && len(t.Attributes) != 0 {
		raw.Attributes, err = json.Marshal(t.Attributes)
		if err != nil {
			return "", nil, err
		}
	}
	if len(raw.Options) == 0 && len(t.Options) != 0 {
		raw.Options, err = json.Marshal(t.Options)
		if err != nil {
			return "", nil, err
		}
	}
	var out strings.Builder
	values := make(map[string]any, 2)
	for _, field := range []struct {
		name string
		raw  json.RawMessage
	}{{"attributes", raw.Attributes}, {"options", raw.Options}} {
		if len(field.raw) == 0 {
			continue
		}
		safe, err := jtext.ShieldJSON(field.raw)
		if err != nil {
			return "", nil, err
		}
		decoder := json.NewDecoder(bytes.NewReader(safe))
		decoder.UseNumber()
		value, err := readJavaValue(decoder, true)
		if err != nil {
			return "", nil, err
		}
		obj, ok := value.(javaObjectValue)
		if !ok || len(obj.keys) == 0 {
			continue
		}
		values[field.name] = tagEqualityValue(obj)
		if out.Len() != 0 {
			out.WriteByte(',')
		}
		writeJacksonString(&out, field.name)
		out.WriteByte(':')
		if dedup {
			JavaHashMapOrderWithCapacity(obj.keys, len(obj.keys))
		}
		writeTagAuditValue(&out, obj)
	}
	return out.String(), values, nil
}

// Map.equals ignores iteration order. Preserve original Java strings and
// Double.equals semantics even when Jackson renders different types alike.
func tagEqualityValue(value any) any {
	switch v := value.(type) {
	case string:
		return jtext.Shield(v)
	case javaDouble:
		return math.Float64bits(float64(v))
	case javaObjectValue:
		fields := make(map[string]any, len(v.fields))
		for key, item := range v.fields {
			fields[jtext.Shield(key)] = tagEqualityValue(item)
		}
		return fields
	case []any:
		items := make([]any, len(v))
		for i, item := range v {
			items[i] = tagEqualityValue(item)
		}
		return items
	default:
		return value
	}
}

// All values come from readJavaValue in Gson mode. Jackson writes the original
// Double text, and its writer leaves Unicode, HTML and line separators literal.
func writeTagAuditValue(b *strings.Builder, value any) {
	switch v := value.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if v {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		writeJacksonString(b, v)
	case javaDouble:
		value := float64(v)
		s := javaFloatString(value)
		if math.IsInf(value, 0) || math.IsNaN(value) {
			writeJacksonString(b, s)
		} else {
			b.WriteString(s)
		}
	case javaObjectValue:
		b.WriteByte('{')
		for i, k := range v.keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJacksonString(b, k)
			b.WriteByte(':')
			writeTagAuditValue(b, v.fields[k])
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			writeTagAuditValue(b, item)
		}
		b.WriteByte(']')
	}
}

func writeJacksonString(b *strings.Builder, s string) {
	const hex = "0123456789ABCDEF"
	b.WriteByte('"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' {
			continue
		}
		b.WriteString(s[start:i])
		start = i + 1
		switch c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			b.WriteString(`\u00`)
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	b.WriteString(s[start:])
	b.WriteByte('"')
}
