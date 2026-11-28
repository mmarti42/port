package pdprest

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/mmarti42/port/internal/jtext"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/mmarti42/port/internal/authz"
)

// Jackson binds each occurrence of a recognized key in order. A top-level
// array/object is invalid even if a later string overwrites it. The ordinary
// Go decode handles a single key. Revisit the original, already validated
// entity only for possible duplicates, escaped names, or UTF-16 escapes.
func opaqueRequestID(object map[string]any, entity []byte) (json.RawMessage, error) {
	value, present := object["requestId"]
	if !present || !bytes.Contains(entity, []byte(`\u`)) && bytes.Count(entity, []byte(`"requestId"`)) < 2 {
		return nil, nil
	}
	text, _ := value.(string)
	preserve := strings.ContainsRune(text, utf8.RuneError) || jtext.HasUnpaired(jtext.Unshield(text))
	decoder := json.NewDecoder(bytes.NewReader(entity))
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	var result, raw json.RawMessage
	for decoder.More() {
		field, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		if err := decoder.Decode(&raw); err != nil {
			return nil, err
		}
		if field != "requestId" {
			continue
		}
		if raw[0] == '[' || raw[0] == '{' {
			return nil, errors.New("requestId must be a scalar")
		}
		// encoding/json changes lone UTF-16 surrogates to U+FFFD. For this
		// opaque echo alone, keep the last original JSON string token.
		result = nil
		if preserve && raw[0] == '"' && bytes.Contains(raw, []byte(`\u`)) {
			result = bytes.Clone(raw)
		}
	}
	return result, nil
}

// Override only the top-level ID of a successful authorization response.
// The standard encoder still writes every field of the original result once.
func echoRequestID(request *http.Request, result any) any {
	state, _ := request.Context().Value(nullableWireKey{}).(nullableWire)
	if state.requestID != nil {
		switch value := result.(type) {
		case authz.Result:
			return struct {
				RequestID json.RawMessage `json:"requestId"`
				authz.Result
			}{state.requestID, value}
		case authz.MultiResult:
			return struct {
				RequestID json.RawMessage `json:"requestId"`
				authz.MultiResult
			}{state.requestID, value}
		}
	}
	return result
}
