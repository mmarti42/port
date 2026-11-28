package policystore_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestPoliciesBeforeTagAssignments(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile("../../testdata/greenplum/evaluator-state/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	tags := read("tags")
	var expected map[string]any
	if err := json.Unmarshal(read("tag-bootstrap-results"), &expected); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"resource", "tag"} {
		var document map[string]any
		if err := json.Unmarshal(read("full"), &document); err != nil {
			t.Fatal(err)
		}
		repo := document
		if scope == "tag" {
			repo = document["tagPolicies"].(map[string]any)
		}
		def := repo["serviceDef"].(map[string]any)
		def["contextEnrichers"] = []any{map[string]any{
			"name": "TagEnricher", "enricher": "org.apache.ranger.plugin.contextenricher.RangerTagEnricher",
			"enricherOptions": map[string]string{"tagRetrieverClassName": "org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever"},
		}}
		policies, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name    string
			packet  []byte
			version int64
		}{
			{"missing", nil, -1}, {"null", []byte("null"), -1}, {"object", []byte("{}"), -1},
			{"empty", []byte(`{"serviceName":"gpdb_dev","tagVersion":0}`), 0}, {"assigned", tags, 1},
		} {
			t.Run(scope+"/"+tc.name, func(t *testing.T) {
				opts := policystore.Options{CacheFile: filepath.Join(t.TempDir(), "cache.json")}
				s, err := policystore.NewWithOptions("gpdb_dev", opts)
				if err != nil {
					t.Fatal(err)
				}
				if err = s.InstallDocuments(policystore.Documents{Policies: policies, Tags: tc.packet}); err != nil {
					t.Fatal(err)
				}
				verify := func(view policystore.View, version int64) {
					t.Helper()
					if view.Versions().Tags != version {
						t.Fatalf("expected tag version %d, got %+v", version, view.Versions())
					}
					for _, check := range []struct {
						database, user string
					}{{"plain", "reader"}, {"classified", "tag_reader"}} {
						resource := &authz.Resource{Name: "database:" + check.database}
						req := authz.Request{User: &authz.User{Name: check.user}, Access: &authz.Access{Resource: resource, Permissions: []string{"select"}}, Context: &authz.Context{ServiceName: "gpdb_dev"}}
						got, err := authz.Authorize(view, "gpdb_dev", req)
						if err != nil {
							t.Fatal(err)
						}
						key := "plain"
						if check.database == "classified" {
							key = "unassigned"
							if version == 1 {
								key = "assigned"
							}
						}
						wire, err := json.Marshal(got)
						if err != nil {
							t.Fatal(err)
						}
						var result any
						if err := json.Unmarshal(wire, &result); err != nil {
							t.Fatal(err)
						}
						if !reflect.DeepEqual(result, expected[key]) {
							t.Fatalf("%s %s at version %d: got %s, expected %v", check.user, check.database, version, wire, expected[key])
						}
					}
				}
				first := s.View()
				verify(first, tc.version)
				if err = s.InstallDocuments(policystore.Documents{Tags: tags}); err != nil {
					t.Fatal(err)
				}
				verify(first, tc.version)
				verify(s.View(), 1)
				if err = s.InstallDocuments(policystore.Documents{Tags: []byte("null")}); err != nil {
					t.Fatal(err)
				}
				cold, err := policystore.NewWithOptions("gpdb_dev", opts)
				if err != nil {
					t.Fatal(err)
				}
				if err = cold.RestoreCache(); err != nil {
					t.Fatal(err)
				}
				verify(cold.View(), 1)
			})
		}
	}
}
