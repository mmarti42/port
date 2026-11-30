package policystore

import (
	"encoding/json"
	"os"
	"testing"
)

func TestGreenplumScriptPrograms(t *testing.T) {
	var programs []struct {
		Method, Script string
	}
	read := func(name string, dst any) {
		t.Helper()
		data, err := os.ReadFile("../../testdata/greenplum/requestscripts/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, dst); err != nil {
			t.Fatal(err)
		}
	}
	read("programs", &programs)
	profileJSON, err := os.ReadFile("../../testdata/apache/requestscripts/profiles.json")
	if err != nil {
		t.Fatal(err)
	}
	var profile struct{ UserStore json.RawMessage }
	if err := json.Unmarshal(profileJSON, &profile); err != nil {
		t.Fatal(err)
	}
	for _, row := range programs {
		t.Run(row.Method, func(t *testing.T) {
			store, err := NewWithOptions("gpdb_dev", Options{EnableImplicitUserStoreEnricher: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.InstallDocuments(Documents{Policies: scriptPolicy(row.Script), Roles: roleDoc(1, "outer"), UserStore: profile.UserStore}); err != nil {
				t.Fatal(err)
			}
			req := functionRequest()
			req.User = "test-user"
			req.UserGroups = []string{"test-group1", "test-group2"}
			for range 2 {
				version := int64(1)
				expectPolicyScriptDenied(t, store, req, 11, &version)
			}
		})
	}
}
