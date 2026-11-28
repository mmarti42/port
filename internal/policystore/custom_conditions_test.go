package policystore_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

func customConditionFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../testdata/greenplum/plugin_options/custom_conditions/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The matching Java test constructs the released RangerEmbeddedAuthorizer with
// seven real property configurations, then compares full/delta repositories.
func TestDisableCustomConditionsMatchesEmbedded(t *testing.T) {
	var fixture struct {
		Modes []struct {
			Name     string
			Disabled bool
		}
		Queries []struct {
			Name, RRN string
			Request   model.AccessRequest
		}
	}
	if err := json.Unmarshal(customConditionFixture(t, "cases"), &fixture); err != nil {
		t.Fatal(err)
	}
	var expected []map[string]any
	if err := json.Unmarshal(customConditionFixture(t, "expected"), &expected); err != nil {
		t.Fatal(err)
	}
	if len(expected) != 234 {
		t.Fatal("real embedded option observation count changed")
	}
	index := 0
	for _, mode := range fixture.Modes {
		store, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{DisableCustomConditions: mode.Disabled})
		if err != nil {
			t.Fatal(err)
		}
		if err = store.Install(customConditionFixture(t, "snapshot"), nil); err != nil {
			t.Fatal(err)
		}
		phases := []string{"initial", "delta"}
		if mode.Disabled {
			phases = append(phases, "unknown-class")
		}
		for _, phase := range phases {
			if phase == "delta" {
				if err = store.InstallUpdate(store.View(), policystore.Documents{Policies: customConditionFixture(t, "delta")}); err != nil {
					t.Fatal(err)
				}
			}
			if phase == "unknown-class" {
				if err = store.Install(customConditionFixture(t, "unknown"), nil); err != nil {
					t.Fatal(err)
				}
			}
			for _, q := range fixture.Queries {
				want := expected[index]
				index++
				t.Run(mode.Name+"/"+phase+"/"+q.Name, func(t *testing.T) {
					req := authz.Request{User: &authz.User{Name: "alice"}, Access: &authz.Access{Resource: &authz.Resource{Name: q.RRN}, Action: "select", Permissions: []string{"select"}}, Context: &authz.Context{ServiceName: "gpdb_dev", AccessTime: 1738368000000}}
					decision, err := authz.Authorize(store.View(), "gpdb_dev", req)
					if err != nil {
						t.Fatal(err)
					}
					permissions, err := authz.GetResourcePermissions(store.View(), "gpdb_dev", authz.ResourcePermissionsRequest{Resource: req.Access.Resource, Context: req.Context})
					if err != nil {
						t.Fatal(err)
					}
					raw, err := store.View().GetResourceACLs(q.Request)
					if err != nil {
						t.Fatal(err)
					}
					masks, filters := []bool{}, []bool{}
					for _, m := range raw.DataMasks {
						masks = append(masks, m.IsConditional)
					}
					for _, f := range raw.RowFilters {
						filters = append(filters, f.IsConditional)
					}
					row := map[string]any{"mode": mode.Name, "disabled": mode.Disabled, "phase": phase, "name": q.Name, "authorization": decision, "permissions": permissions, "acls": map[string]any{"users": raw.Users, "groups": raw.Groups, "roles": raw.Roles, "masks": masks, "filters": filters}}
					encoded, err := json.Marshal(row)
					if err != nil {
						t.Fatal(err)
					}
					var actual map[string]any
					if err = json.Unmarshal(encoded, &actual); err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(actual, want) {
						expectedJSON, _ := json.Marshal(want)
						t.Errorf("Go %s\nJava %s", encoded, expectedJSON)
					}
				})
			}
		}
	}
	if index != len(expected) {
		t.Fatal("not all real observations were compared")
	}
}

func TestDisableCustomConditionsCacheAndDelta(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "cache.json")
	store, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{DisableCustomConditions: true, CacheFile: cache})
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Install(customConditionFixture(t, "snapshot"), nil); err != nil {
		t.Fatal(err)
	}
	q := model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "analytics", "schema": "public", "table": "item"}}}
	for _, disabled := range []bool{false, true} {
		restored, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{DisableCustomConditions: disabled, CacheFile: cache})
		if err != nil {
			t.Fatal(err)
		}
		if err = restored.RestoreCache(); err != nil {
			t.Fatal(err)
		}
		result, err := restored.Evaluate(q)
		if err != nil {
			t.Fatal(err)
		}
		if result.IsAllowed != disabled {
			t.Fatalf("raw condition or local option was lost on cache restore: disabled=%v, result=%+v", disabled, result)
		}
	}
	old := store.View()
	if err = store.InstallUpdate(old, policystore.Documents{Policies: customConditionFixture(t, "delta")}); err != nil {
		t.Fatal(err)
	}
	before, err := old.Evaluate(q)
	if err != nil {
		t.Fatal(err)
	}
	after, err := store.Evaluate(q)
	if err != nil {
		t.Fatal(err)
	}
	if !before.IsAllowed || !after.IsAllowed || before.PolicyVersion == nil || after.PolicyVersion == nil || *before.PolicyVersion != 1 || *after.PolicyVersion != 2 {
		t.Fatalf("delta changed the pinned generation: before=%+v after=%+v", before, after)
	}
	cached, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(cached, []byte("conditions")) {
		t.Fatal("cache stripped raw conditions")
	}
}

func TestDisableCustomConditionsCannotComeFromPolicyJSON(t *testing.T) {
	var raw map[string]any
	if err := json.Unmarshal(customConditionFixture(t, "snapshot"), &raw); err != nil {
		t.Fatal(err)
	}
	raw["serviceDef"].(map[string]any)["disableCustomConditions"] = true
	raw["serviceConfig"] = map[string]string{"ranger.plugin.greenplum.policyengine.option.disable.custom.conditions": "true"}
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	store, err := policystore.New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Install(data, nil); err != nil {
		t.Fatal(err)
	}
	result, err := store.Evaluate(model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "analytics", "schema": "public", "table": "item"}}})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsAllowed {
		t.Fatal("downloaded policy JSON bypassed a required condition")
	}
	if err = store.Install(customConditionFixture(t, "unknown"), nil); err == nil {
		t.Fatal("normal mode accepted an unsupported condition evaluator")
	}
}
