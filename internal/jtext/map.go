package jtext

import (
	"bytes"
	"encoding/json"
	"sort"
)

// RawObject preserves UTF-16 map keys while leaving each JSON value available
// to its own decoder (for example Gson or Jackson's untyped number handling).
type RawObject map[string]json.RawMessage

func (m *RawObject) UnmarshalJSON(raw []byte) error {
	safe, err := ShieldJSON(raw)
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(safe, &fields); err != nil {
		return err
	}
	if !bytes.Equal(raw, safe) {
		original := make(map[string]json.RawMessage, len(fields))
		for key, value := range fields {
			value, err = UnshieldJSON(value)
			if err != nil {
				return err
			}
			original[Unshield(key)] = value
		}
		fields = original
	}
	*m = fields
	return nil
}

func (m RawObject) MarshalJSON() ([]byte, error) { return ObjectKeys(m) }

// ObjectKeys projects a JSON object's already encoded values through the
// standard encoder. Only the keys are interpreted as Java names.
func ObjectKeys(values map[string]json.RawMessage) ([]byte, error) {
	if values == nil {
		return []byte("null"), nil
	}
	// Map values can contain an unrelated marker, so encode keys separately.
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []byte{'{'}
	for i, k := range keys {
		if i > 0 {
			out = append(out, ',')
		}
		name, err := Quote(k)
		if err != nil {
			return nil, err
		}
		out = append(out, name...)
		out = append(out, ':')
		if values[k] == nil {
			out = append(out, "null"...)
		} else {
			out = append(out, values[k]...)
		}
	}
	return append(out, '}'), nil
}
