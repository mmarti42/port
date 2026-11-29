package policystore_test

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestGreenplumCollectionPolicies(t *testing.T) {
	const baseDir = "../../testdata/greenplum/"
	read := func(path string, dest any) {
		t.Helper()
		raw, err := os.ReadFile(baseDir + path)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(raw, dest); err != nil {
			t.Fatal(err)
		}
	}
	var rows []struct {
		Name, Script, Diagnostic string
		Allow                    bool
	}
	read("requestscripts/collections.json", &rows)
	var snapshot map[string]json.RawMessage
	read("greenplum_programs.json", &snapshot)
	delete(snapshot, "tests")
	type fields = map[string]any
	policies := make([]fields, len(rows))
	for i, row := range rows {
		// Same service definition and policy-item shape as CollectionPoliciesOracle.
		policies[i] = fields{
			"id": 2000 + i, "version": 2, "name": row.Name, "isAuditEnabled": true,
			"resources": fields{"database": fields{"values": []string{fmt.Sprintf("collection_%d", i)}}},
			"policyItems": []fields{{"groups": []string{"public"}, "accesses": []fields{{"type": "select", "isAllowed": true}},
				"conditions": []fields{{"type": "_expression", "values": []string{row.Script}}}}},
		}
	}
	raw, err := json.Marshal(policies)
	if err != nil {
		t.Fatal(err)
	}
	snapshot["policies"] = raw
	doc, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	store, err := policystore.New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Install(doc, nil); err != nil {
		t.Fatal(err)
	}
	for i, row := range rows {
		t.Run(row.Name, func(t *testing.T) {
			var req authz.Request
			payload := fmt.Sprintf(`{"user":{"name":"alice"},"access":{"resource":{"name":"database:collection_%d"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}`, i)
			if err := json.Unmarshal([]byte(payload), &req); err != nil {
				t.Fatal(err)
			}
			result, err := authz.Authorize(store.View(), "gpdb_dev", req)
			if row.Diagnostic != "" {
				if err == nil || !strings.Contains(err.Error(), "ambiguous Rhino Java representation") || result.Decision == "ALLOW" {
					t.Fatalf("expected a diagnostic for a %s key, got %+v, %v", row.Diagnostic, result, err)
				}
				if os.Getenv("GP6_STRICT_ACCEPTANCE") == "1" {
					t.Errorf("STRICT_MISMATCH %s: Ranger returned allow=%t; Go returned %v", row.Name, row.Allow, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			decision, id := "DENY", int64(-1)
			if row.Allow {
				decision, id = "ALLOW", int64(2000+i)
			}
			access := result.Permissions["select"].Access
			if result.Decision != decision || access.Decision != decision || access.Policy.ID != id || row.Allow && (access.Policy.Version == nil || *access.Policy.Version != 2) {
				t.Fatalf("expected %s policy %d, got %+v", decision, id, result)
			}
		})
	}
}
