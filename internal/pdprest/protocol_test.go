package pdprest

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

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
	}, map[string][]string{"gp": {"delegate"}})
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
			Name, Method, Path, Body string
			Headers                  map[string][]string
			Caller                   *string
			Expected                 struct {
				Status                                              int
				ContentType, Allow, Location, BodyKind, Title, Text string
				ResourceInvoked                                     bool
				Error                                               map[string]any
			}
		}
	}
	if err = json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != 108 {
		t.Fatal("HTTP oracle fixture observation count changed")
	}
	h := protocolHandler(t)
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			request := httptest.NewRequest(tc.Method, tc.Path, strings.NewReader(tc.Body))
			for name, values := range tc.Headers {
				for _, value := range values {
					request.Header.Add(name, value)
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
				if !strings.Contains(body, "http://wadl.dev.java.net/2009/02") {
					t.Error("missing WADL namespace")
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
	resolve,err:=HeaderCaller("X-Remote-User",[]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")});if err!=nil {t.Fatal(err)}
	h:=protocolHandler(t);h.caller=resolve
	request:=httptest.NewRequest(http.MethodPost,"/authz/v1/authorize",strings.NewReader(`{"user":{"name":"alice"},"access":{"resource":{"name":"table:a/b/c"},"permissions":["select"]},"context":{"serviceName":"gp"}}`))
	request.RemoteAddr="127.0.0.1:41000";request.Header.Set("Content-Type","application/json");request.Header.Set("X-Remote-User"," \u00a0alice\u00a0 ")
	if got:=resolve(request);got!="\u00a0alice\u00a0" {t.Fatalf("trim changed a principal: %q",got)}
	response:=httptest.NewRecorder();h.ServeHTTP(response,request)
	if response.Code!=http.StatusForbidden {t.Fatalf("changed principal bypassed delegation: %d %s",response.Code,response.Body.String())}
}
