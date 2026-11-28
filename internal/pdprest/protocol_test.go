package pdprest

import (
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

func protocolHandler(t *testing.T) *Handler {
	t.Helper()
	store, _ := policystore.New("gp")
	if err := store.Install([]byte(`{"serviceName":"gp","serviceDef":{"name":"greenplum","resources":[{"name":"database"},{"name":"schema","parent":"database"},{"name":"table","parent":"schema"}],"accessTypes":[{"name":"select"}]},"policies":[{"id":1,"resources":{"database":{"values":["*"]},"schema":{"values":["*"]},"table":{"values":["*"]}},"policyItems":[{"users":["alice"],"accesses":[{"type":"select"}]}]}]}`), nil); err != nil {
		t.Fatal(err)
	}
	h, err := New(store, "gp", func(request *http.Request) string {
		if values, ok := request.Header["X-Probe-Caller"]; ok && len(values) > 0 {
			return values[0]
		}
		return "alice"
	}, map[string][]string{"gp": {"delegate"}, "*": {"wilddelegate"}, "empty": {" ", ""}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestRealJerseyProtocolFixture(t *testing.T) {
	data, err := os.ReadFile("../../testdata/apache/pdp/http-protocol.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name, Method, Path, Body, Scheme string
			Headers                          map[string][]string
			Caller                           *string
			Expected                         struct {
				Status                                              int
				ContentType, Allow, Location, BodyKind, Title, Text string
				ResourceInvoked                                     bool
				Error                                               map[string]any
				WADL                                                map[string]any
			}
		}
	}
	if err = json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != 150 {
		t.Fatal("HTTP oracle fixture observation count changed")
	}
	h := protocolHandler(t)
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			request := httptest.NewRequest(tc.Method, tc.Path, strings.NewReader(tc.Body))
			if tc.Scheme == "https" {
				request.TLS = &tls.ConnectionState{}
			}
			for name, values := range tc.Headers {
				for _, value := range values {
					request.Header.Add(name, value)
					if strings.EqualFold(name, "Host") {
						request.Host = value
					}
				}
			}
			if tc.Caller != nil {
				request.Header.Set("X-Probe-Caller", *tc.Caller)
			}
			before := h.stats.requests.Load()
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			if response.Code != tc.Expected.Status {
				t.Errorf("status %d, Java %d; body %s", response.Code, tc.Expected.Status, response.Body.String())
			}
			for name, want := range map[string]string{"Content-Type": tc.Expected.ContentType, "Allow": tc.Expected.Allow, "Location": tc.Expected.Location} {
				if got := response.Header().Get(name); got != want {
					t.Errorf("%s=%q, Java %q", name, got, want)
				}
			}
			if invoked := h.stats.requests.Load() != before; invoked != tc.Expected.ResourceInvoked {
				t.Errorf("resource invoked=%t, Java %t", invoked, tc.Expected.ResourceInvoked)
			}
			body := response.Body.String()
			switch tc.Expected.BodyKind {
			case "json":
				var actual map[string]any
				if err := json.Unmarshal(response.Body.Bytes(), &actual); err != nil {
					t.Fatal(err)
				}
				if tc.Expected.Error != nil && !reflect.DeepEqual(actual, tc.Expected.Error) {
					t.Errorf("error %#v, Java %#v", actual, tc.Expected.Error)
				}
			case "empty":
				if body != "" {
					t.Errorf("nonempty body %q", body)
				}
			case "html":
				if !strings.Contains(body, "<title>"+tc.Expected.Title+"</title>") {
					t.Errorf("missing transport title %q", tc.Expected.Title)
				}
			case "xml":
				origin := "http://example.com"
				if tc.Scheme == "https" {
					origin = "https://example.com"
				}
				actual, err := describeWADL(strings.NewReader(body), origin)
				if err != nil {
					t.Fatal(err)
				}
				canonicalizeWADL(tc.Expected.WADL)
				if !reflect.DeepEqual(actual, tc.Expected.WADL) {
					t.Errorf("WADL tree %#v, Java %#v", actual, tc.Expected.WADL)
				}
			case "text":
				if body == "" {
					t.Error("empty diagnostic")
				}
				if tc.Expected.Text != "" && body != tc.Expected.Text {
					t.Errorf("text %q, Java %q", body, tc.Expected.Text)
				}
			default:
				t.Fatal("unknown oracle body kind")
			}
		})
	}
}

func TestResourceErrorsRemainDistinctFromTransport(t *testing.T) {
	h := protocolHandler(t)
	for _, tc := range []struct {
		err     error
		status  int
		message string
	}{{errors.New("AUTHZ-400-00-008: missing access context"), 400, "AUTHZ-400-00-008: missing access context"}, {errors.New("unexpected backend failure"), 500, "Internal Server Error"}} {
		response := httptest.NewRecorder()
		h.stats.observe(response, func(w http.ResponseWriter) { reply(w, nil, tc.err) })
		var body struct{ Code, Message string }
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if response.Code != tc.status || body.Message != tc.message {
			t.Fatal(response.Code, body)
		}
	}
	if h.stats.requests.Load() != 2 || h.stats.badRequest.Load() != 1 || h.stats.serverError.Load() != 1 {
		t.Fatal("resource errors were omitted from counters")
	}
}

func TestTrustedHeaderKeepsJavaNonbreakingSpaceIdentity(t *testing.T) {
	resolve, err := HeaderCaller("X-Remote-User", []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	if err != nil {
		t.Fatal(err)
	}
	h := protocolHandler(t)
	h.caller = resolve
	request := httptest.NewRequest(http.MethodPost, "/authz/v1/authorize", strings.NewReader(`{"user":{"name":"alice"},"access":{"resource":{"name":"table:a/b/c"},"permissions":["select"]},"context":{"serviceName":"gp"}}`))
	request.RemoteAddr = "127.0.0.1:41000"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Remote-User", " \u00a0alice\u00a0 ")
	if got := resolve(request); got != "\u00a0alice\u00a0" {
		t.Fatalf("trim changed a principal: %q", got)
	}
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("changed principal bypassed delegation: %d %s", response.Code, response.Body.String())
	}
}

// This is the same functional XML projection as HttpProtocolOracle: compare
// expanded namespace names, attributes, child order and text; omit doc elements.
func describeWADL(reader io.Reader, origin string) (map[string]any, error) {
	decoder := xml.NewDecoder(reader)
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		if start, ok := token.(xml.StartElement); ok {
			result, err := describeWADLElement(decoder, start, origin)
			if err == nil {
				canonicalizeWADL(result)
			}
			return result, err
		}
	}
}

// Jersey builds sibling resource declarations from maps. Only contiguous runs
// of WADL resources with distinct explicit paths are unordered. Method and MIME
// order, duplicate paths, namespace names and all other XML content stay intact.
func canonicalizeWADL(element map[string]any) {
	children, _ := element["children"].([]any)
	for _, child := range children {
		if nested, ok := child.(map[string]any); ok {
			canonicalizeWADL(nested)
		}
	}
	resourcePath := func(child any) (string, bool) {
		nested, ok := child.(map[string]any)
		if !ok || nested["name"] != "{"+wadlNamespace+"}resource" {
			return "", false
		}
		attrs, _ := nested["attributes"].(map[string]any)
		path, ok := attrs["path"].(string)
		return path, ok
	}
	for start := 0; start < len(children); {
		if _, ok := resourcePath(children[start]); !ok {
			start++
			continue
		}
		seen := map[string]bool{}
		end, unique := start, true
		for end < len(children) {
			path, ok := resourcePath(children[end])
			if !ok {
				break
			}
			unique = unique && !seen[path]
			seen[path] = true
			end++
		}
		if unique {
			slices.SortFunc(children[start:end], func(a, b any) int {
				left, _ := resourcePath(a)
				right, _ := resourcePath(b)
				return model.CompareJavaStrings(left, right)
			})
		}
		start = end
	}
}

func TestWADLCanonicalizesOnlyDistinctSiblingResources(t *testing.T) {
	const post = `<method id="authorize" name="POST"><request><representation mediaType="application/json"/></request><response><representation mediaType="application/json"/></response></method>`
	const options = `<method id="apply" name="OPTIONS"/>`
	const first = `<resource path="/authorize">` + post + options + `</resource>`
	const second = `<resource path="/permissions"><method id="getResourcePermissions" name="POST"/></resource>`
	project := func(text string) map[string]any {
		t.Helper()
		body := `<application xmlns="http://wadl.dev.java.net/2009/02"><grammars/><resources base="http://pdp:6500/authz/"><resource path="/v1">` + text + `</resource></resources></application>`
		result, err := describeWADL(strings.NewReader(body), "http://pdp:6500")
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	want := project(first + second)
	if actual := project(second + first); !reflect.DeepEqual(actual, want) {
		t.Fatal("a real Jersey sibling-resource permutation was treated as an API change")
	}
	for name, changed := range map[string]string{
		"method order":           strings.Replace(first, post+options, options+post, 1) + second,
		"method ID":              strings.Replace(first, `id="authorize"`, `id="different"`, 1) + second,
		"MIME":                   strings.Replace(first, `application/json`, `text/plain`, 1) + second,
		"request response order": strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(first, "request", "temporary"), "response", "request"), "temporary", "response") + second,
		"different path":         strings.Replace(first, `path="/authorize"`, `path="/other"`, 1) + second,
	} {
		t.Run(name, func(t *testing.T) {
			if reflect.DeepEqual(project(changed), want) {
				t.Fatal("canonicalization hid a functional XML change")
			}
		})
	}
	// Equal path declarations retain order, and another element splits a run.
	duplicateA := `<resource path="same"><method id="one" name="GET"/></resource>`
	duplicateB := `<resource path="same"><method id="two" name="GET"/></resource>`
	if reflect.DeepEqual(project(duplicateA+duplicateB), project(duplicateB+duplicateA)) {
		t.Fatal("duplicate resource paths were reordered")
	}
	separator := `<method id="separator" name="GET"/>`
	if reflect.DeepEqual(project(first+separator+second), project(second+separator+first)) {
		t.Fatal("resources were moved across another XML element")
	}
}
func describeWADLElement(decoder *xml.Decoder, start xml.StartElement, origin string) (map[string]any, error) {
	expanded := func(name xml.Name) string {
		if name.Space == "" {
			return name.Local
		}
		return "{" + name.Space + "}" + name.Local
	}
	result := map[string]any{"name": expanded(start.Name)}
	attributes := map[string]any{}
	for _, attr := range start.Attr {
		if attr.Name.Space == "xmlns" || attr.Name.Local == "xmlns" {
			continue
		}
		value := attr.Value
		if attr.Name.Local == "base" && value == origin+"/authz/" {
			value = "$ORIGIN/authz/"
		}
		attributes[expanded(attr.Name)] = value
	}
	if len(attributes) > 0 {
		result["attributes"] = attributes
	}
	var children []any
	var text strings.Builder
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		switch token := token.(type) {
		case xml.StartElement:
			if token.Name.Space == wadlNamespace && token.Name.Local == "doc" {
				if err := decoder.Skip(); err != nil {
					return nil, err
				}
				continue
			}
			child, err := describeWADLElement(decoder, token, origin)
			if err != nil {
				return nil, err
			}
			children = append(children, child)
		case xml.CharData:
			text.Write(token)
		case xml.EndElement:
			if token.Name != start.Name {
				return nil, fmt.Errorf("unmatched XML end %v", token.Name)
			}
			if len(children) > 0 {
				result["children"] = children
			}
			if value := strings.TrimSpace(text.String()); value != "" {
				result["text"] = value
			}
			return result, nil
		}
	}
}

func TestWADLUsesActualTLSAndEscapesPath(t *testing.T) {
	h := protocolHandler(t)
	server := httptest.NewTLSServer(h)
	defer server.Close()
	response, err := server.Client().Get(server.URL + "/authz/application.wadl")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	actual, err := describeWADL(response.Body, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	resources := actual["children"].([]any)[1].(map[string]any)
	if response.StatusCode != 200 || resources["attributes"].(map[string]any)["base"] != "$ORIGIN/authz/" {
		t.Fatal(response.StatusCode, actual)
	}
	request := httptest.NewRequest(http.MethodOptions, "/authz/v1;x=a&b/authorize;x=x&y", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, request)
	if !strings.Contains(recorder.Body.String(), "&amp;") {
		t.Fatal("unescaped WADL path", recorder.Body.String())
	}
	if _, err := describeWADL(recorder.Body, "http://example.com"); err != nil {
		t.Fatal(err)
	}
	if h.stats.requests.Load() != 0 {
		t.Fatal("WADL is framework metadata, not a Ranger REST method call")
	}
}
