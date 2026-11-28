package pdprest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

func TestRangerPDPServlets(t *testing.T) {
	document, err := os.ReadFile("../../testdata/greenplum/pdp/servlets.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Path, Method, Raw, ID  string
		Type, Allow, Challenge, Body *string
		Entity                       json.RawMessage
		Headers                      map[string]string
		Status                       int
		Load, Stop                   bool
		JSON                         map[string]json.RawMessage
		Metrics                      map[string]int
	}
	if err := json.Unmarshal(document, &cases); err != nil {
		t.Fatal(err)
	}
	store, err := policystore.New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(store, "gpdb_dev", AuthenticatedCaller, nil)
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := HeaderCaller("X-Remote-User", []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	if err != nil {
		t.Fatal(err)
	}
	jwt, err := NewJWTVerifier("http://127.0.0.1:1/jwks", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, stop := context.WithCancel(t.Context())
	defer stop()
	server := httptest.NewServer(h.ServerHandler(lifetime, JWTMethod(jwt), HeaderMethod(trusted)))
	defer server.Close()
	uuid4 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	for _, test := range cases {
		t.Run(test.Name, func(t *testing.T) {
			if test.Load {
				if err := store.LoadFiles("../../testdata/greenplum/greenplum_access.json", "", "", ""); err != nil {
					t.Fatal(err)
				}
			}
			if test.Stop {
				stop()
			}
			body := test.Raw
			if len(test.Entity) > 0 {
				body = string(test.Entity)
			}
			req, err := http.NewRequest(test.Method, server.URL+test.Path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range test.Headers {
				req.Header.Set(k, v)
			}
			response, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			raw, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != test.Status {
				t.Errorf("status %d, want %d; %s", response.StatusCode, test.Status, raw)
			}
			id := response.Header.Get("X-Request-Id")
			if test.ID == "" && !uuid4.MatchString(id) || test.ID != "" && test.ID != id {
				t.Errorf("request id %q (supplied %q)", id, test.ID)
			}
			for k, expected := range map[string]*string{"Content-Type": test.Type, "Allow": test.Allow, "WWW-Authenticate": test.Challenge} {
				if expected != nil && *expected != response.Header.Get(k) {
					t.Errorf("%s = %q, want %q", k, response.Header.Get(k), *expected)
				}
			}
			if test.Body != nil && *test.Body != string(raw) {
				t.Errorf("body %q, want %q", raw, *test.Body)
			}
			if test.JSON != nil {
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(raw, &fields); err != nil {
					t.Fatal(err)
				}
				for k, v := range test.JSON {
					if string(fields[k]) != string(v) {
						t.Errorf("body.%s = %s, want %s", k, fields[k], v)
					}
				}
			}
			if test.Metrics != nil {
				lines := strings.Split(string(raw), "\n")
				for k, v := range test.Metrics {
					if !slices.Contains(lines, fmt.Sprintf("ranger_pdp_%s %d", k, v)) {
						t.Errorf("%s %d missing from %s", k, v, raw)
					}
				}
			}
		})
	}
}

func TestOrderedAuthenticationChallenges(t *testing.T) {
	fail := func(http.ResponseWriter, *http.Request) { t.Error("challenge dispatched the request") }
	jwt, err := NewJWTVerifier("http://127.0.0.1:1/jwks", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	krb := KerberosMethod(func([]byte) (string, []byte, error) { return "", nil, fmt.Errorf("invalid ticket") })
	handler := Authenticate(http.HandlerFunc(fail), krb, JWTMethod(jwt))
	for _, test := range []struct {
		header     string
		challenges []string
		body       bool
	}{
		{"", []string{"Negotiate", `Bearer realm="Ranger PDP"`}, true},
		{"negotiate ignored", []string{"Negotiate", `Bearer realm="Ranger PDP"`}, true},
		{"Negotiate invalid", []string{"Negotiate"}, false},
		{"Bearer invalid", []string{`Bearer realm="Ranger PDP", error="invalid_token"`}, false},
	} {
		req := httptest.NewRequest("GET", "/authz/v1/authorize", nil)
		req.Header.Set("Authorization", test.header)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != 401 || !slices.Equal(w.Header().Values("WWW-Authenticate"), test.challenges) || (w.Body.Len() != 0) != test.body {
			t.Errorf("Authorization %q: %d, %v, %q", test.header, w.Code, w.Header(), w.Body)
		}
	}
}

func TestNegotiateTokenEncoding(t *testing.T) {
	for _, encoded := range []string{"+/8=", "+/8", "-_8", " + / 8 = ", "+/8=ignored"} {
		if got := decodeNegotiateToken(encoded); string(got) != "\xfb\xff" {
			t.Errorf("%q decoded to %x", encoded, got)
		}
	}
	for _, encoded := range []string{"?", "A", "=AAAA"} {
		if got := decodeNegotiateToken(encoded); len(got) != 0 {
			t.Errorf("%q decoded to %x", encoded, got)
		}
	}
}
