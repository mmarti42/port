package authz

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

// AuthorizationOracle.authorize runs these requests with the release
// RangerEmbeddedAuthorizer, a Jackson read and the same ServicePolicies.
func TestJavaWireValueDecisions(t *testing.T) {
	data, err := os.ReadFile("../../testdata/greenplum/embedded/wire_values.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := policystore.New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Install(data, nil); err != nil {
		t.Fatal(err)
	}
	tests, err := os.ReadFile("../../testdata/greenplum/embedded/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var suites []struct {
		Snapshot string
		Cases    []json.RawMessage
	}
	if err = json.Unmarshal(tests, &suites); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, suite := range suites {
		if suite.Snapshot != "embedded/wire_values.json" {
			continue
		}
		for _, row := range suite.Cases {
			var req Request
			if err = json.Unmarshal(row, &req); err != nil {
				t.Fatal(err)
			}
			t.Run(req.RequestID, func(t *testing.T) {
				got, err := Authorize(s.View(), "gpdb_dev", req)
				if err != nil {
					t.Fatal(err)
				}
				want := "ALLOW"
				if req.RequestID == "large integer mismatches rounded user" || strings.HasSuffix(req.RequestID, "must deny") {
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
