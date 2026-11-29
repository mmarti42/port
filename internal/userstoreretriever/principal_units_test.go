package userstoreretriever

import (
	"context"
	"encoding/json"
	"github.com/mmarti42/port/internal/jtext"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSourceJavaPrincipalUnits(t *testing.T) {
	props, err := properties("u\\ud800=A\nu\\ufffd=B\nu\\ud801=C\n")
	if err != nil {
		t.Fatal(err)
	}
	a := jtext.FromUnits([]uint16{'u', 0xd800})
	c := jtext.FromUnits([]uint16{'u', 0xd801})
	if len(props) != 3 || props[a] != "A" || props["u�"] != "B" || props[c] != "C" {
		t.Fatalf("properties: %q", props)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = io.WriteString(w, `{"access_token":"local"}`)
			return
		}
		_, _ = io.WriteString(w, `{"body":{"u\ud800":{"x":["A"]},"u\ufffd":{"x":["B"]},"u\ud801":{"x":["C"]}}}`)
	}))
	defer server.Close()
	cfg := writeTestConfig(t, server.URL, map[string]json.RawMessage{"headers": []byte("[]"), "params": []byte("[]")})
	src, err := New(nil, Environment{HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	attrs, err := src.fromURL(context.Background(), server.URL+"/data", cfg, nil)
	if err != nil || len(attrs) != 3 || attrs[a]["x"] != "A" || attrs["u�"]["x"] != "B" || attrs[c]["x"] != "C" {
		t.Fatalf("HTTP attribute response: %q, %v", attrs, err)
	}
}
