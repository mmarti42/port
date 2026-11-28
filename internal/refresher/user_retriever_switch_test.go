package refresher

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

// The same file-backed retriever and policy 853 run in UserRetrieverSwitchOracle.
func TestUserRetrieverSwitch(t *testing.T) {
	dir := t.TempDir()
	attributes := filepath.Join(dir, "team.properties")
	if err := os.WriteFile(attributes, []byte("z=ops\n"), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../testdata/greenplum/userstore/dedup-policies.json")
	if err != nil {
		t.Fatal(err)
	}
	var full map[string]any
	if err = json.Unmarshal(data, &full); err != nil {
		t.Fatal(err)
	}
	def := full["serviceDef"].(map[string]any)["contextEnrichers"].([]any)[0].(map[string]any)
	def["enricherOptions"] = map[string]string{"userStoreRetrieverClassName": "org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever", "retriever_1_api": "attrName=team,dataFile=" + attributes}
	policies := filepath.Join(dir, "policies.json")
	data, err = json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(policies, data, 0600); err != nil {
		t.Fatal(err)
	}
	check := func(store *policystore.Store, allow bool) {
		t.Helper()
		result, err := store.Evaluate(model.AccessRequest{User: "z", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "attribute"}}})
		id := int64(-1)
		if allow {
			id = 853
		}
		if err != nil || result.IsAllowed != allow || result.PolicyID != id {
			t.Fatalf("allow=%v wantID=%d result=%+v err=%v", allow, id, result, err)
		}
	}
	for _, disabled := range []bool{false, true} {
		options := policystore.Options{DisableUserStoreRetriever: disabled, CacheFile: filepath.Join(t.TempDir(), "cache.json")}
		store, err := policystore.NewWithOptions("gpdb_dev", options)
		if err != nil {
			t.Fatal(err)
		}
		refresh := NewLocal(store, dir)
		diagnostic, fatal := refresh.LoadFiles(t.Context(), policies, "", "", "")
		if diagnostic != nil || fatal != nil {
			t.Fatal(diagnostic, fatal)
		}
		check(store, !disabled)
		if !disabled {
			opts := options
			opts.DisableUserStoreRetriever = true
			cold, _ := policystore.NewWithOptions("gpdb_dev", opts)
			if err := cold.RestoreCache(); err != nil {
				t.Fatal(err)
			}
			check(cold, false)
			if cold.Versions().UserStore != -1 {
				t.Fatal("stale normalization store", cold.Versions())
			}
		}
		for i, team := range []string{"dev", "ops"} {
			users := []byte(fmt.Sprintf(`{"userStoreVersion":%d,"userAttrMapping":{"z":{"team":%q}}}`, i+1, team))
			if err := store.InstallDocuments(policystore.Documents{UserStore: users, MaterializedUserStore: true}); err != nil {
				t.Fatal(err)
			}
			check(store, team == "ops")
		}
		cold, _ := policystore.NewWithOptions("gpdb_dev", options)
		if err := cold.RestoreCache(); err != nil {
			t.Fatal(err)
		}
		check(cold, true)
	}
}
