package authz

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

func TestActionJSONRoundTrip(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{`{}`, ""}, {`{"action":null}`, ""}, {`{"action":""}`, `""`},
		{`{"action":"x\ud801"}`, `"x\ud801"`}, {`{"action":"�"}`, `"�"`},
	} {
		for _, dst := range []any{new(Access), new(model.AccessRequest)} {
			if err := json.Unmarshal([]byte(tc.input), dst); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(dst)
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]json.RawMessage
			if err := json.Unmarshal(raw, &wire); err != nil || string(wire["action"]) != tc.want {
				t.Fatalf("%T input %s gave action %s, want %s (%v)", dst, tc.input, wire["action"], tc.want, err)
			}
		}
	}
}

// AuthorizationOracle.authorize runs these requests with the release
// RangerEmbeddedAuthorizer, a Jackson read and the same ServicePolicies.
func TestJavaWireValueDecisions(t *testing.T) {
	tests, err := os.ReadFile("../../testdata/greenplum/embedded/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var suites []struct {
		Snapshot        string
		ExpectedDenials []string
		Cases           []json.RawMessage
	}
	if err = json.Unmarshal(tests, &suites); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, suite := range suites {
		if suite.ExpectedDenials == nil {
			continue
		}
		s, err := policystore.New("gpdb_dev")
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join("../../testdata/greenplum", suite.Snapshot))
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Install(data, nil); err != nil {
			t.Fatal(err)
		}
		for _, row := range suite.Cases {
			req := Request{Context: &Context{ServiceName: "gpdb_dev", AccessTime: 1738368000000}}
			if err = json.Unmarshal(row, &req); err != nil {
				t.Fatal(err)
			}
			t.Run(req.RequestID, func(t *testing.T) {
				got, err := Authorize(s.View(), "gpdb_dev", req)
				if err != nil {
					t.Fatal(err)
				}
				want := "ALLOW"
				if slices.Contains(suite.ExpectedDenials, req.RequestID) {
					want = "DENY"
				}
				if got.Decision != want {
					t.Fatalf("got %s, want %s", got.Decision, want)
				}
			})
			count++
		}
	}
	if count == 0 {
		t.Fatal("missing wire-value fixture")
	}
}
