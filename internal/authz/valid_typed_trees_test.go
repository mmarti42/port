package authz

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

func TestValidTypedResourceTrees(t *testing.T) {
	const service = "gp_graph"
	read := func(file string, destination any) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("../../testdata/greenplum/embedded", file))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, destination); err != nil {
			t.Fatal(err)
		}
	}
	var suite struct {
		Queries  []struct{ Name, RRN string }
		Versions []json.RawMessage
	}
	var expected struct {
		Stages    map[string]map[string]string
		Responses map[string]any
	}
	read("valid-typed-trees.json", &suite)
	read("valid-typed-tree-results.json", &expected)
	check := func(stage string, view policystore.View) {
		t.Helper()
		if len(expected.Stages[stage]) != len(suite.Queries) {
			t.Fatalf("incomplete %s reference", stage)
		}
		for _, query := range suite.Queries {
			ctx := &Context{ServiceName: service, AccessTime: 1738368000000}
			resource := &Resource{Name: query.RRN}
			row := map[string]any{}
			right, err := Authorize(view, service, Request{User: &User{Name: "reader"}, Context: ctx, Access: &Access{Resource: resource, Permissions: []string{"select"}}})
			if err != nil {
				row["authorizeError"] = err.Error()
			} else {
				row["authorize"] = right
			}
			permissions, err := GetResourcePermissions(view, service, ResourcePermissionsRequest{Resource: resource, Context: ctx})
			if err != nil {
				row["permissionsError"] = err.Error()
			} else {
				row["permissions"] = permissions
			}
			data, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			var got any
			if err = json.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			want := expected.Responses[expected.Stages[stage][query.Name]]
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s/%s: Java %v; Go %s", stage, query.Name, want, data)
			}
		}
	}
	opts := policystore.Options{CacheFile: filepath.Join(t.TempDir(), "policies.cache")}
	newStore := func() *policystore.Store {
		t.Helper()
		store, err := policystore.NewWithOptions(service, opts)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	running := newStore()
	var previous []policystore.View
	for i, doc := range suite.Versions {
		if err := running.InstallUpdate(running.View(), policystore.Documents{Policies: doc}); err != nil {
			t.Fatal(err)
		}
		current := "live" + strconv.Itoa(i+1)
		check(current, running.View())
		for j, held := range previous {
			check("live"+strconv.Itoa(j+1), held)
		}
		previous = append(previous, running.View())
		fresh := newStore()
		if err := fresh.RestoreCache(); err != nil {
			t.Fatal(err)
		}
		check("cold"+strconv.Itoa(i+1), fresh.View())
	}
}
