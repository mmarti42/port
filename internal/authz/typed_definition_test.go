package authz

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

// TypedDefinitionOracle reads the same expectations with the released Java plugin.
func TestTypedDefinitionsAcrossRefresh(t *testing.T) {
	const service = "gpdb_dev"
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("../../testdata/greenplum/evaluator-state", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	change := func(name string, edit func(map[string]any)) []byte {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(read(name), &doc); err != nil {
			t.Fatal(err)
		}
		edit(doc)
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	tagged := func(name string, removeTypedDefs bool) []byte {
		return change(name, func(doc map[string]any) {
			def := doc["tagPolicies"].(map[string]any)["serviceDef"].(map[string]any)
			def["contextEnrichers"] = []any{map[string]any{
				"itemId": 1, "name": "TagEnricher", "enricher": "org.apache.ranger.plugin.contextenricher.RangerTagEnricher",
				"enricherOptions": map[string]string{"tagRetrieverClassName": "org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever"},
			}}
			if removeTypedDefs {
				delete(def, "dataMaskDef")
				delete(def, "rowFilterDef")
			}
		})
	}
	// Each group has queries and one eight-column expected table per stage.
	// Decode the two groups separately from the human-readable field header.
	var doc struct{ Lifecycle, Partial map[string]json.RawMessage }
	if err := json.Unmarshal(read("typed-definition-checks.json"), &doc); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, view policystore.View, group map[string]json.RawMessage, stage string) {
		t.Helper()
		var queries [][2]string
		var expected [][8]int64
		for field, target := range map[string]any{"queries": &queries, stage: &expected} {
			if err := json.Unmarshal(group[field], target); err != nil {
				t.Fatal(err)
			}
		}
		if len(queries) == 0 || len(queries) != len(expected) {
			t.Fatalf("%s: got %d queries for %d expected results", stage, len(queries), len(expected))
		}
		for i, query := range queries {
			t.Run(stage+"/"+query[0]+"/"+query[1], func(t *testing.T) {
				ctx := &Context{ServiceName: service, AccessTime: 1738368000000}
				resource := &Resource{Name: query[0]}
				result, err := Authorize(view, service, Request{User: &User{Name: query[1]}, Access: &Access{Resource: resource, Permissions: []string{"select"}}, Context: ctx})
				if err != nil {
					t.Fatal(err)
				}
				permissions, err := GetResourcePermissions(view, service, ResourcePermissionsRequest{Resource: resource, Context: ctx})
				if err != nil {
					t.Fatal(err)
				}
				r, err := view.Resource(resource.Name)
				if err != nil {
					t.Fatal(err)
				}
				req := model.AccessRequest{User: query[1], AccessType: "select", Resource: r, AccessTime: &model.AccessTime{Time: time.UnixMilli(ctx.AccessTime)}}
				mask, err := view.EvaluateTransform(req, model.DataMask)
				if err != nil {
					t.Fatal(err)
				}
				filter, err := view.EvaluateTransform(req, model.RowFilter)
				if err != nil {
					t.Fatal(err)
				}
				acl, err := view.GetResourceACLs(req)
				if err != nil {
					t.Fatal(err)
				}
				decision := result.Permissions["select"]
				got := [8]int64{decision.Access.Policy.ID, -1, -1, mask.PolicyID, filter.PolicyID, int64(len(acl.DataMasks)), int64(len(acl.RowFilters)), -1}
				if decision.DataMask != nil {
					got[1] = decision.DataMask.Policy.ID
					if decision.DataMask.MaskType != "MASK_CUSTOM" || decision.DataMask.MaskedValue == nil || *decision.DataMask.MaskedValue != "'***'" {
						t.Errorf("unexpected mask %+v", decision.DataMask)
					}
				}
				if decision.RowFilter != nil {
					got[2] = decision.RowFilter.Policy.ID
					expr := "department = 'audit'"
					if got[2] == 320 {
						expr = "active"
					}
					if decision.RowFilter.FilterExpr != expr {
						t.Errorf("filter %q, want %q", decision.RowFilter.FilterExpr, expr)
					}
				}
				if perm, ok := permissions.Users[query[1]]["select"]; ok {
					got[7] = perm.Access.Policy.ID
				}
				wantDecision := "DENY"
				if expected[i][0] >= 0 {
					wantDecision = "ALLOW"
				}
				if result.Decision != wantDecision || got != expected[i] {
					t.Errorf("%s %v, want %s %v", result.Decision, got, wantDecision, expected[i])
				}
			})
		}
	}
	cache := filepath.Join(t.TempDir(), "cache.json")
	newStore := func() *policystore.Store {
		s, err := policystore.NewWithOptions(service, policystore.Options{CacheFile: cache})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := newStore()
	if err := s.InstallUpdate(s.View(), policystore.Documents{Policies: tagged("full.json", false), Tags: read("tags.json")}); err != nil {
		t.Fatal(err)
	}
	check(t, s.View(), doc.Lifecycle, "prior")
	if err := s.InstallUpdate(s.View(), policystore.Documents{Policies: tagged("audit-delta.json", false)}); err != nil {
		t.Fatal(err)
	}
	check(t, s.View(), doc.Lifecycle, "live")
	s = newStore()
	if err := s.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	check(t, s.View(), doc.Lifecycle, "restored")
	s = newStore()
	if err := s.InstallDocuments(policystore.Documents{Policies: tagged("full.json", true), Tags: read("tags.json")}); err != nil {
		t.Fatal(err)
	}
	check(t, s.View(), doc.Lifecycle, "tagDefinitionRemoved")
	for _, shape := range []string{"asWritten", "missing", "null", "empty", "emptyResources", "nullResources"} {
		t.Run(shape, func(t *testing.T) {
			input := change("partial-typed.json", func(doc map[string]any) {
				def := doc["serviceDef"].(map[string]any)
				switch shape {
				case "missing":
					delete(def, "dataMaskDef")
				case "null":
					def["dataMaskDef"] = nil
				case "empty":
					def["dataMaskDef"] = map[string]any{}
				case "emptyResources":
					def["dataMaskDef"] = map[string]any{"resources": []any{}}
				case "nullResources":
					def["dataMaskDef"] = map[string]any{"resources": nil}
				}
			})
			s := newStore()
			if err := s.InstallDocuments(policystore.Documents{Policies: input}); err != nil {
				t.Fatal(err)
			}
			stage := "noMask"
			if shape == "asWritten" {
				stage = shape
			}
			check(t, s.View(), doc.Partial, stage)
		})
	}
}
