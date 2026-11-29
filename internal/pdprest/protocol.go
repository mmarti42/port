package pdprest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/model"
	"html"
	"io"
	"math"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const resourceAllow = "POST,OPTIONS"

// Jersey matches raw resource paths, ignores matrix parameters after the
// servlet mapping, permits one trailing slash and does not redirect duplicates.
func resourcePath(request *http.Request) (string, int) {
	// Tomcat rejects these URI delimiters in the Host domain before dispatch.
	if strings.ContainsAny(request.Host, "&<>\"'/\\?#%") {
		return "", http.StatusBadRequest
	}
	path := request.URL.EscapedPath()
	if strings.Contains(strings.ToLower(path), "%2f") || strings.Contains(strings.ToLower(path), "%5c") {
		return "", http.StatusBadRequest
	}
	if !strings.HasPrefix(path, "/authz/") {
		return "", http.StatusNotFound
	}
	parts := strings.Split(strings.TrimPrefix(path, "/authz/"), "/")
	for index, part := range parts {
		parts[index], _, _ = strings.Cut(part, ";")
	}
	path = "/authz/" + strings.Join(parts, "/")
	path = strings.TrimSuffix(path, "/")
	switch path {
	case "/authz/v1/authorize", "/authz/v1/authorizeMulti", "/authz/v1/permissions", "/authz/application.wadl":
		return path, 0
	}
	return "", http.StatusNotFound
}

func transportFailure(w http.ResponseWriter, r *http.Request, status int) {
	label := fmt.Sprintf("HTTP Status %d – %s", status, http.StatusText(status))
	body := `<!doctype html><html lang="en"><head><title>` + html.EscapeString(label) + `</title></head><body><h1>` + html.EscapeString(label) + `</h1></body></html>`
	w.Header().Set("Content-Type", "text/html;charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
}

type mediaRange struct {
	kind, subtype string
	params        map[string]string
	quality       float64
	order         int
}

func parseMedia(value string) (mediaRange, error) {
	typeName, params, err := mime.ParseMediaType(value)
	if err != nil {
		return mediaRange{}, err
	}
	kind, subtype, ok := strings.Cut(typeName, "/")
	if !ok || kind == "" || subtype == "" {
		return mediaRange{kind: typeName, params: params, quality: 1}, nil
	}
	return mediaRange{kind: strings.ToLower(kind), subtype: strings.ToLower(subtype), params: params, quality: 1}, nil
}
func splitMedia(values []string) []string {
	var result []string
	for _, value := range values {
		start := 0
		quoted, escape := false, false
		for index, char := range value {
			if escape {
				escape = false
				continue
			}
			if quoted && char == '\\' {
				escape = true
				continue
			}
			if char == '"' {
				quoted = !quoted
			}
			if char == ',' && !quoted {
				result = append(result, strings.TrimSpace(value[start:index]))
				start = index + 1
			}
		}
		result = append(result, strings.TrimSpace(value[start:]))
	}
	return result
}
func acceptRanges(request *http.Request) ([]mediaRange, int) {
	var result []mediaRange
	for index, text := range splitMedia(request.Header.Values("Accept")) {
		if text == "" {
			continue
		}
		range_, err := parseMedia(text)
		if err != nil {
			return nil, http.StatusBadRequest
		}
		range_.order = index
		if value, exists := range_.params["q"]; exists {
			quality, err := strconv.ParseFloat(value, 64)
			if err != nil || math.IsNaN(quality) || quality < 0 || quality > 1 {
				return nil, http.StatusBadRequest
			}
			range_.quality = quality
		}
		result = append(result, range_)
	}
	if len(result) == 0 {
		result = []mediaRange{{kind: "*", subtype: "*", quality: 1}}
	}
	slices.SortStableFunc(result, func(a, b mediaRange) int {
		if a.quality > b.quality {
			return -1
		}
		if a.quality < b.quality {
			return 1
		}
		specific := func(m mediaRange) int {
			n := 0
			if m.kind != "*" {
				n++
			}
			if m.subtype != "*" {
				n++
			}
			return n
		}
		if n := specific(b) - specific(a); n != 0 {
			return n
		}
		return len(b.params) - len(a.params)
	})
	return result, 0
}
func (m mediaRange) matches(kind, subtype string) bool {
	return (m.kind == "*" || m.kind == kind) && (m.subtype == "*" || m.subtype == subtype)
}
func formatMedia(kind, subtype string, params map[string]string, quality bool) string {
	copy := make(map[string]string, len(params))
	for key, value := range params {
		if quality || key != "q" {
			copy[key] = value
		}
	}
	// FormatMediaType inserts a space before each parameter. Jersey omits that
	// separator space, but spaces inside quoted parameter values are significant.
	formatted := mime.FormatMediaType(kind+"/"+subtype, copy)
	var result strings.Builder
	quoted, escape := false, false
	for index := 0; index < len(formatted); index++ {
		char := formatted[index]
		result.WriteByte(char)
		if escape {
			escape = false
			continue
		}
		if quoted && char == '\\' {
			escape = true
			continue
		}
		if char == '"' {
			quoted = !quoted
		}
		if char == ';' && !quoted && index+1 < len(formatted) && formatted[index+1] == ' ' {
			index++
		}
	}
	return result.String()
}
func postMedia(request *http.Request, body []byte) (string, int) {
	values := request.Header.Values("Content-Type")
	if len(values) > 1 {
		return "", http.StatusBadRequest
	}
	if len(values) == 0 || values[0] == "" {
		if len(body) != 0 {
			return "", http.StatusUnsupportedMediaType
		}
	} else {
		content, err := parseMedia(values[0])
		if err != nil || content.subtype == "" {
			return "", http.StatusBadRequest
		}
		if q, exists := content.params["q"]; exists {
			value, err := strconv.ParseFloat(q, 64)
			if err != nil || math.IsNaN(value) || value < 0 || value > 1 {
				return "", http.StatusInternalServerError
			}
		}
		if content.kind != "application" || content.subtype != "json" {
			return "", http.StatusUnsupportedMediaType
		}
	}
	ranges, status := acceptRanges(request)
	if status != 0 {
		return "", status
	}
	for _, range_ := range ranges {
		if range_.matches("application", "json") {
			return formatMedia("application", "json", range_.params, false), 0
		}
	}
	return "", http.StatusNotAcceptable
}
func serveOptions(w http.ResponseWriter, request *http.Request, path string) {
	ranges, status := acceptRanges(request)
	if status != 0 {
		transportFailure(w, request, status)
		return
	}
	for _, range_ := range ranges {
		var content, body string
		switch {
		case path != "/authz/application.wadl" && range_.matches("application", "vnd.sun.wadl+xml"):
			content = formatMedia("application", "vnd.sun.wadl+xml", range_.params, false)
			body = wadlDocument(request, path, false)
		case range_.matches("text", "plain"):
			content = formatMedia("text", "plain", range_.params, false)
			body = "POST, OPTIONS"
			if path == "/authz/application.wadl" {
				body = "HEAD, GET, OPTIONS"
			}
		case range_.subtype != "" && range_.kind != "*" && range_.subtype != "*":
			content = formatMedia(range_.kind, range_.subtype, range_.params, true)
		default:
			continue
		}
		allow := resourceAllow
		if path == "/authz/application.wadl" {
			allow = "HEAD,GET,OPTIONS"
		}
		w.Header().Set("Allow", allow)
		w.Header().Set("Content-Type", content)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
		return
	}
	transportFailure(w, request, http.StatusNotAcceptable)
}

type mediaWriter struct {
	http.ResponseWriter
	media string
}

func (w mediaWriter) WriteHeader(status int) {
	if w.Header().Get("Content-Type") == "application/json" {
		w.Header().Set("Content-Type", w.media)
	}
	w.ResponseWriter.WriteHeader(status)
}

// Jackson's default provider binds the first JSON value and ignores trailing
// values, accepts an empty/whitespace entity as null and supports scalar-to-
// string coercion. Unknown wire fields are ignored, with case-sensitive names.
func decodeEntity[T any](w http.ResponseWriter, request *http.Request) (*T, string, bool) {
	stringRead := model.BeginHTTPStringRead()
	body, err := io.ReadAll(request.Body)
	if err != nil {
		parseFailure(w, err)
		return nil, "", false
	}
	media, status := postMedia(request, body)
	if status != 0 {
		transportFailure(w, request, status)
		return nil, "", false
	}
	body = bytes.TrimPrefix(body, []byte{0xef, 0xbb, 0xbf})
	if !utf8.Valid(body) {
		parseFailure(w, fmt.Errorf("invalid UTF-8 JSON input"))
		return nil, "", false
	}
	// Keep the original entity for opaque requestId and the normalized entity
	// for Jackson-style scalar coercions. Escaping names prevents loss through
	// the intermediate encoding/json map.
	original := body
	prefix := int64(len(body))
	if bytes.Contains(body, []byte("\\u")) || bytes.Contains(body, []byte("\ufdd0")) {
		scan := json.NewDecoder(bytes.NewReader(body))
		var first json.RawMessage
		if err := scan.Decode(&first); err == nil {
			prefix = scan.InputOffset()
			body, err = jtext.ShieldJSON(first)
			if err != nil {
				parseFailure(w, err)
				return nil, "", false
			}
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var wire any
	if err = decoder.Decode(&wire); err == io.EOF {
		return nil, media, true
	} else if err != nil {
		parseFailure(w, err)
		return nil, "", false
	}
	if wire == nil {
		return nil, media, true
	}
	object, ok := wire.(map[string]any)
	if !ok {
		parseFailure(w, fmt.Errorf("cannot deserialize request object from %T", wire))
		return nil, "", false
	}
	stringIdentities := observeHTTPStringIdentities(object, stringRead)
	normalizeWire(object)
	id, err := opaqueRequestID(object, original[:prefix])
	if err != nil {
		parseFailure(w, err)
		return nil, "", false
	}
	bindNullableWire(request, object, id)
	data, err := json.Marshal(object)
	if err != nil {
		parseFailure(w, err)
		return nil, "", false
	}
	data, err = jtext.UnshieldJSON(data)
	if err != nil {
		parseFailure(w, err)
		return nil, "", false
	}
	var result T
	if err = json.Unmarshal(data, &result); err != nil {
		parseFailure(w, err)
		return nil, "", false
	}
	stringIdentities.bind(&result)
	return &result, media, true
}
func parseFailure(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = io.WriteString(w, "Cannot deserialize JSON request: "+err.Error())
}
func normalizeWire(object map[string]any) {
	keepFields(object, "requestId", "user", "access", "accesses", "resource", "context")
	coerceStrings(object, "requestId")
	if user, ok := object["user"].(map[string]any); ok {
		keepFields(user, "name", "groups", "roles", "attributes")
		coerceStrings(user, "name")
		coerceArrays(user, "groups", "roles")
	}
	if access, ok := object["access"].(map[string]any); ok {
		normalizeAccess(access)
	}
	if accesses, ok := object["accesses"].([]any); ok {
		for _, value := range accesses {
			if access, ok := value.(map[string]any); ok {
				normalizeAccess(access)
			}
		}
	}
	if resource, ok := object["resource"].(map[string]any); ok {
		normalizeResource(resource)
	}
	if context, ok := object["context"].(map[string]any); ok {
		keepFields(context, "serviceName", "serviceType", "accessTime", "clientIpAddress", "forwardedIpAddresses", "additionalInfo")
		coerceStrings(context, "serviceName", "serviceType", "clientIpAddress")
		coerceArrays(context, "forwardedIpAddresses")
	}
}
func normalizeAccess(access map[string]any) {
	keepFields(access, "resource", "permissions", "action")
	coerceStrings(access, "action")
	coerceArrays(access, "permissions")
	if resource, ok := access["resource"].(map[string]any); ok {
		normalizeResource(resource)
	}
}
func normalizeResource(resource map[string]any) {
	keepFields(resource, "name", "subResources", "nameMatchScope", "attributes")
	coerceStrings(resource, "name", "nameMatchScope")
	coerceArrays(resource, "subResources")
}
func keepFields(object map[string]any, names ...string) {
	for key := range object {
		if !slices.Contains(names, key) {
			delete(object, key)
		}
	}
}
func scalarString(value any) any {
	switch value := value.(type) {
	case json.Number:
		return value.String()
	case bool:
		return strconv.FormatBool(value)
	default:
		return value
	}
}
func coerceStrings(object map[string]any, names ...string) {
	for _, name := range names {
		if value, ok := object[name]; ok {
			object[name] = scalarString(value)
		}
	}
}
func coerceArrays(object map[string]any, names ...string) {
	for _, name := range names {
		if values, ok := object[name].([]any); ok {
			for index, value := range values {
				values[index] = scalarString(value)
			}
		}
	}
}
