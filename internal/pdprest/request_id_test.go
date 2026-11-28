package pdprest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/mmarti42/port/internal/policystore"
)

// Compare units with Java String.chars(). Decoding JSON directly to a Go
// string here would turn both a lone surrogate and U+FFFD into the same ID.
func jsonStringUnits(t *testing.T, token json.RawMessage) []uint16 {
	t.Helper()
	if !json.Valid(token) || token[0] != '"' {
		t.Fatalf("expected a JSON string token, got %s", token)
	}
	var units []uint16
	for p := 1; p < len(token)-1; {
		if token[p] == '\\' && token[p+1] == 'u' {
			n, err := strconv.ParseUint(string(token[p+2:p+6]), 16, 16)
			if err != nil {
				t.Fatal(err)
			}
			units = append(units, uint16(n))
			p += 6
		} else if token[p] == '\\' {
			var character string
			if err := json.Unmarshal([]byte{'"', '\\', token[p+1], '"'}, &character); err != nil {
				t.Fatal(err)
			}
			units = append(units, uint16(character[0]))
			p += 2
		} else {
			character, size := utf8.DecodeRune(token[p:])
			units = utf16.AppendRune(units, character)
			p += size
		}
	}
	return units
}

func TestGenuineEmbeddedHTTPRequestIDs(t *testing.T) {
	var fixture struct {
		Snapshot string
		Cases    []struct {
			Name, Path, Body, Caller string
			Expected                 struct {
				Status         int
				RequestIDUnits []uint16
				AbsentText     string
				Decision       string
			}
		}
	}
	input, err := os.ReadFile("../../testdata/apache/pdp/http-request-ids.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(input, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != 66 {
		t.Fatalf("expected 66 embedded HTTP observations, got %d", len(fixture.Cases))
	}
	store, err := policystore.New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LoadFiles("../../testdata/greenplum/"+fixture.Snapshot, "", "", ""); err != nil {
		t.Fatal(err)
	}
	caller := func(req *http.Request) string { return req.Header.Get("X-Probe-Caller") }
	handler, err := New(store, "gpdb_dev", caller, map[string][]string{"gpdb_dev": {"delegate"}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler.ServerHandler(context.Background(), HeaderMethod(caller)))
	defer server.Close()
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, server.URL+tc.Path, strings.NewReader(tc.Body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Probe-Caller", tc.Caller)
			response, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != tc.Expected.Status {
				t.Fatalf("got HTTP %d, Java %d: %s", response.StatusCode, tc.Expected.Status, body)
			}
			if tc.Expected.AbsentText != "" && bytes.Contains(body, []byte(tc.Expected.AbsentText)) {
				t.Fatalf("unexpected reflected text in %s", body)
			}
			var object map[string]json.RawMessage
			if strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
				if err := json.Unmarshal(body, &object); err != nil {
					t.Fatal(err)
				}
			}
			if tc.Expected.Decision != "" && string(object["decision"]) != strconv.Quote(tc.Expected.Decision) {
				t.Fatalf("expected Java decision %s, got %s", tc.Expected.Decision, body)
			}
			id, present := object["requestId"]
			if present != (tc.Expected.RequestIDUnits != nil) {
				t.Fatalf("unexpected requestId presence: %s", body)
			}
			if present {
				if units := jsonStringUnits(t, id); !slices.Equal(units, tc.Expected.RequestIDUnits) {
					t.Fatalf("wire %s has units %04X, Java %04X", id, units, tc.Expected.RequestIDUnits)
				}
				t.Logf("requestId token %s", id)
			}
			delete(object, "requestId")
			for name, value := range object {
				if bytes.Contains(value, []byte(`"requestId":`)) {
					t.Fatalf("nested requestId in %s: %s", name, value)
				}
			}
		})
	}
}
