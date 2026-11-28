package pdprest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/mmarti42/port/internal/model"
)

type nullableWireKey struct{}
type nullableWire struct {
	mapKeyError  string
	subResources []any
	requestID    json.RawMessage
}

// The public Go request structs deliberately retain their []string fields.
// Jackson additionally permits null String-set elements on the HTTP boundary.
// Keep that transport distinction in a private request-context value; input
// context/additionalInfo cannot create or overwrite it.
func bindNullableWire(request *http.Request, object map[string]any, requestID json.RawMessage) {
	state := nullableWire{}
	path, _ := resourcePath(request)
	if path == "/authz/v1/permissions" {
		if resource, ok := object["resource"].(map[string]any); ok {
			if values, ok := resource["subResources"].([]any); ok && containsNull(values) {
				state.subResources = nullableStringSet(values)
			}
		}
	} else {
		state.requestID = requestID
		var accesses []any
		multi := path == "/authz/v1/authorizeMulti"
		if multi {
			accesses, _ = object["accesses"].([]any)
		} else {
			accesses = []any{object["access"]}
		}
		for index, value := range accesses {
			access, ok := value.(map[string]any)
			if !ok {
				continue
			}
			permissions, _ := access["permissions"].([]any)
			prefix := ""
			if multi {
				prefix = fmt.Sprintf("org.apache.ranger.authz.model.RangerMultiAuthzResult[\"accesses\"]->java.util.ArrayList[%d]->", index)
			}
			prefix += "org.apache.ranger.authz.model.RangerAuthzResult[\"permissions\"]->java.util.HashMap["
			if containsNull(permissions) {
				state.mapKeyError = prefix + "\"null\"]"
				break
			}
			resource, ok := access["resource"].(map[string]any)
			if !ok {
				continue
			}
			values, _ := resource["subResources"].([]any)
			if containsNull(values) && len(permissions) > 0 {
				// The request's permissions are a HashSet, and the result is a
				// HashMap initially sized to that set. Jackson serializes map order.
				set := nullableStringSet(permissions)
				names := make([]string, len(set))
				for i, value := range set {
					names[i], _ = value.(string)
				}
				model.JavaHashMapOrderWithCapacity(names, len(names))
				state.mapKeyError = prefix + fmt.Sprintf("%q]->org.apache.ranger.authz.model.RangerAuthzResult$PermissionResult[\"subResources\"]->java.util.HashMap[\"null\"]", names[0])
				break
			}
		}
	}
	if state.mapKeyError != "" || state.subResources != nil || state.requestID != nil {
		*request = *request.WithContext(context.WithValue(request.Context(), nullableWireKey{}, state))
	}
}
func containsNull(values []any) bool {
	for _, value := range values {
		if value == nil {
			return true
		}
	}
	return false
}

// Both null and "" have Java hash zero, while remaining distinct set values.
// The original order within a hash bucket is retained by JavaHashMapOrder.
func nullableStringSet(values []any) []any {
	type key struct {
		text   string
		isNull bool
	}
	seen := map[key]bool{}
	var names []string
	queues := map[string][]any{}
	for _, value := range values {
		text, ok := value.(string)
		if value != nil && !ok {
			continue
		}
		k := key{text, value == nil}
		if seen[k] {
			continue
		}
		seen[k] = true
		names = append(names, text)
		queues[text] = append(queues[text], value)
	}
	model.JavaHashMapOrder(names)
	result := make([]any, 0, len(names))
	for _, name := range names {
		result = append(result, queues[name][0])
		queues[name] = queues[name][1:]
	}
	return result
}

func nullableWireWriter(w http.ResponseWriter, request *http.Request) http.ResponseWriter {
	state, ok := request.Context().Value(nullableWireKey{}).(nullableWire)
	if !ok || state.mapKeyError == "" && state.subResources == nil {
		return w
	}
	return &nullableResponseWriter{ResponseWriter: w, state: state}
}

type nullableResponseWriter struct {
	http.ResponseWriter
	state  nullableWire
	status int
	failed bool
}

func (w *nullableResponseWriter) WriteHeader(status int) {
	w.status = status
	if status >= 200 && status < 300 && w.state.mapKeyError != "" {
		// This is a provider failure after a successful REST return. Keep the
		// writer below runtimeStats: Java counts the resource's original 200.
		w.failed = true
		w.Header().Set("Content-Type", "text/plain")
		w.ResponseWriter.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w.ResponseWriter, "Null key for a Map not allowed in JSON (use a converting NullKeySerializer?) (through reference chain: "+w.state.mapKeyError+")")
		return
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *nullableResponseWriter) Write(data []byte) (int, error) {
	if w.failed {
		return len(data), nil
	}
	if w.status >= 200 && w.status < 300 && w.state.subResources != nil && strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		var body map[string]any
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		if err := decoder.Decode(&body); err != nil {
			return 0, err
		}
		if resource, ok := body["resource"].(map[string]any); ok {
			resource["subResources"] = w.state.subResources
		}
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		_, err = w.ResponseWriter.Write(encoded)
		if err != nil {
			return 0, err
		}
		return len(data), nil
	}
	return w.ResponseWriter.Write(data)
}
