package jtext

import (
	"encoding/json"
	"sort"
)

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
		out = append(out, values[k]...)
	}
	return append(out, '}'), nil
}
