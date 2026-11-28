package pdprest

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

// EmbeddedHttpOracle uses the original RangerEmbeddedAuthorizer and its real
// plugin, not the mock authorizer used by the independent routing/media oracle.
func TestGenuineEmbeddedHTTPNullableJSON(t *testing.T) {
	data, err := os.ReadFile("../../testdata/apache/pdp/http-corners.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Snapshot string
		Cases    []struct {
			Name, Path, Body, Caller string
			Expected                 struct {
				Status      int
				ContentType string
				JSON        json.RawMessage
				Body        *string
				Metrics     map[string]uint64
			}
		}
	}
	if err = json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != 204 {
		t.Fatal("real embedded HTTP observation count changed")
	}
	policies, err := os.ReadFile("../../testdata/greenplum/" + fixture.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	store, err := policystore.New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Install(policies, nil); err != nil {
		t.Fatal(err)
	}
	h, err := New(store, "gpdb_dev", func(r *http.Request) string { return r.Header.Get("X-Probe-Caller") }, map[string][]string{"gpdb_dev": {"delegate"}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h.ServerHandler(context.Background(), HeaderMethod(func(r *http.Request) string { return r.Header.Get("X-Probe-Caller") })))
	defer server.Close()
	counters := func() map[string]uint64 {
		return map[string]uint64{"requests": h.stats.requests.Load(), "success": h.stats.success.Load(), "badRequest": h.stats.badRequest.Load(), "serverError": h.stats.serverError.Load(), "authFailure": h.stats.authFailure.Load()}
	}
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			before := counters()
			request, err := http.NewRequest(http.MethodPost, server.URL+tc.Path, strings.NewReader(tc.Body))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-Probe-Caller", tc.Caller)
			response, err := server.Client().Do(request)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != tc.Expected.Status || response.Header.Get("Content-Type") != tc.Expected.ContentType {
				t.Fatalf("HTTP %d %q, Java %d %q; %s", response.StatusCode, response.Header.Get("Content-Type"), tc.Expected.Status, tc.Expected.ContentType, body)
			}
			if len(tc.Expected.JSON) > 0 {
				var actual, want any
				if err = json.Unmarshal(body, &actual); err != nil {
					t.Fatal(err)
				}
				if err = json.Unmarshal(tc.Expected.JSON, &want); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(actual, want) {
					t.Errorf("JSON %s, Java %s", body, tc.Expected.JSON)
				}
			}
			if tc.Expected.Body != nil && string(body) != *tc.Expected.Body {
				t.Errorf("body %q, Java %q", body, *tc.Expected.Body)
			}
			for key, value := range counters() {
				if delta := value - before[key]; delta != tc.Expected.Metrics[key] {
					t.Errorf("resource counter %s=%d, Java %d", key, delta, tc.Expected.Metrics[key])
				}
			}
		})
	}
}
