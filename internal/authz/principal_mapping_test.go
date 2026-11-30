package authz

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

func TestGreenplumPrincipalMapping(t *testing.T) {
	checkGreenplumPrincipalMapping(t, "principal_mapping.json")
}

func TestNullableGroupScripts(t *testing.T) {
	checkGreenplumPrincipalMapping(t, "null_group_scripts.json")
}

func checkGreenplumPrincipalMapping(t *testing.T, name string) {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/greenplum/requestprocessor/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Service, Roles json.RawMessage
		Stores         map[string]json.RawMessage
		Profiles       []struct {
			Name, Store   string
			PolicyVersion *int64
			Options       policystore.Options
			ServiceConfig json.RawMessage
			Tests         []struct {
				User, Database string
				Groups         json.RawMessage
				PolicyID       int64
				Error          bool
			}
		}
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, profile := range fixture.Profiles {
		t.Run(profile.Name, func(t *testing.T) {
			version := int64(9)
			if profile.PolicyVersion != nil {
				version = *profile.PolicyVersion
			}
			var snapshot map[string]json.RawMessage
			if err := json.Unmarshal(fixture.Service, &snapshot); err != nil {
				t.Fatal(err)
			}
			snapshot["serviceConfig"] = profile.ServiceConfig
			policies, err := json.Marshal(snapshot)
			if err != nil {
				t.Fatal(err)
			}
			store, err := policystore.NewWithOptions("gpdb_dev", profile.Options)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.InstallDocuments(policystore.Documents{Policies: policies, Roles: fixture.Roles, UserStore: fixture.Stores[profile.Store]}); err != nil {
				t.Fatal(err)
			}
			// The null-group suite binds each database to a script item for reader.
			scriptIDs := map[string]int64{}
			if name == "null_group_scripts.json" {
				var scripts []struct {
					ID        int64
					Resources map[string]struct{ Values []string }
				}
				if err := json.Unmarshal(snapshot["policies"], &scripts); err != nil {
					t.Fatal(err)
				}
				for _, p := range scripts {
					for _, db := range p.Resources["database"].Values {
						scriptIDs[db] = p.ID
					}
				}
			}
			for _, row := range profile.Tests {
				wire, err := json.Marshal(struct {
					Name   string          `json:"name"`
					Groups json.RawMessage `json:"groups,omitempty"`
				}{row.User, row.Groups})
				if err != nil {
					t.Fatal(err)
				}
				var user User
				if err := json.Unmarshal(wire, &user); err != nil {
					t.Fatal(err)
				}
				req := Request{
					User:    &user,
					Access:  &Access{Resource: &Resource{Name: "database:" + row.Database}, Permissions: []string{"select"}},
					Context: &Context{ServiceName: "gpdb_dev"},
				}
				result, err := Authorize(store.View(), "gpdb_dev", req)
				if id, ok := scriptIDs[row.Database]; ok {
					got := result.Permissions["select"].Access
					if err != nil || result.Decision != "DENY" || got.Reason != "JavaScript execution is disabled" || got.Policy.ID != id || got.Policy.Version == nil || *got.Policy.Version != version {
						t.Fatalf("script policy %d: %+v, %v", id, result, err)
					}
					continue
				}
				if row.Error {
					if err == nil {
						t.Errorf("%+v: expected Ranger NullPointerException", row)
					}
					continue
				}
				if err != nil {
					t.Fatalf("%+v: %v", row, err)
				}
				got := result.Permissions["select"].Access
				want := "DENY"
				if row.PolicyID >= 0 {
					want = "ALLOW"
				}
				if result.Decision != want || got.Decision != want || got.Policy.ID != row.PolicyID || (got.Policy.Version != nil) != (row.PolicyID >= 0) || got.Policy.Version != nil && *got.Policy.Version != version {
					t.Errorf("%+v: got %+v, overall %s", row, got, result.Decision)
				}
			}
		})
	}
}
