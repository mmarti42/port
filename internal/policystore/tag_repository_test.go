package policystore

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func tagRepositoryDocument(t *testing.T, file string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(evaluatorFixture(t, file), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func encodeTagDocument(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestTagRepositoryTransitions(t *testing.T) {
	var suite struct {
		Scenarios []struct {
			Header string
			Stages []struct {
				Operation         string
				Enabled, Disabled [2]string // Live engine and a fresh engine built from its cache.
			}
		}
	}
	if err := json.Unmarshal(evaluatorFixture(t, "tag-repository.json"), &suite); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range suite.Scenarios {
		for _, disabled := range []bool{false, true} {
			label := "enabled"
			if disabled {
				label = "disabled"
			}
			t.Run(scenario.Header+"/"+label, func(t *testing.T) {
				opts := Options{CacheFile: filepath.Join(t.TempDir(), "pdp.json"), DisableTagPolicyEvaluation: disabled}
				store, err := NewWithOptions("gpdb_dev", opts)
				if err != nil {
					t.Fatal(err)
				}
				full := tagRepositoryDocument(t, "full.json")
				tag := full["tagPolicies"].(map[string]any)
				tagDef := tag["serviceDef"]
				policies := tag["policies"].([]any)
				switch scenario.Header {
				case "absent":
					delete(full, "tagPolicies")
				case "no-name":
					delete(tag, "serviceName")
				case "empty-name":
					tag["serviceName"] = ""
				case "space-name":
					tag["serviceName"] = " "
				case "no-definition":
					delete(tag, "serviceDef")
				}
				for i, stage := range scenario.Stages {
					doc := full
					if i > 0 {
						doc = tagRepositoryDocument(t, "audit-delta.json")
						doc["policyVersion"] = 4 + i
						doc["serviceDef"] = full["serviceDef"]
						doc["tagPolicies"].(map[string]any)["serviceDef"] = tagDef
						switch stage.Operation {
						case "resource":
						case "resource-no-tag":
							delete(doc, "tagPolicies")
						default:
							kind := map[string]int{"create": 0, "update": 1, "delete": 2}[stage.Operation]
							var changes []any
							for j, policy := range policies {
								changes = append(changes, map[string]any{"id": (4+i)*100 + j, "changeType": kind, "policy": policy})
							}
							doc["policyDeltas"] = changes
						}
					}
					input := Documents{Policies: encodeTagDocument(t, doc)}
					if i == 0 {
						input.Tags = evaluatorFixture(t, "tags.json")
					}
					if err := store.InstallUpdate(store.View(), input); err != nil {
						t.Fatalf("%s: %v", stage.Operation, err)
					}
					expected := stage.Enabled
					if disabled {
						expected = stage.Disabled
					}
					checkTagRepository(t, stage.Operation, store, expected[0])
					cold, err := NewWithOptions("gpdb_dev", opts)
					if err != nil {
						t.Fatal(err)
					}
					if err := cold.RestoreCache(); err != nil {
						t.Fatalf("%s/cache: %v", stage.Operation, err)
					}
					checkTagRepository(t, stage.Operation+"/cache", cold, expected[1])
				}
			})
		}
	}
}

func checkTagRepository(t *testing.T, step string, store *Store, want string) {
	t.Helper()
	if present := store.View().state.policySource.TagPolicies != nil; present != (want != "absent") {
		t.Errorf("%s: repository present=%t, want %s", step, present, want)
	}
	req := model.AccessRequest{User: "tag_reader", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "classified"}}}
	for _, kind := range []int{0, model.DataMask, model.RowFilter} {
		var result model.AccessResult
		var err error
		if kind == 0 {
			result, err = store.Evaluate(req)
		} else {
			var typed model.TransformResult
			typed, err = store.EvaluateTransform(req, kind)
			result = typed.AccessResult
		}
		wantID := int64(-1)
		if want == "matched" {
			wantID = int64(2200 + kind)
		}
		if err != nil || result.PolicyID != wantID || result.IsAllowed != (want == "matched") {
			t.Errorf("%s/%d: id=%d allowed=%t err=%v, want %s/%d", step, kind, result.PolicyID, result.IsAllowed, err, want, wantID)
		}
	}
}

func TestTagAssignmentsFollowEnricherOwner(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		for _, onResource := range []bool{false, true} {
			full := tagRepositoryDocument(t, "full.json")
			service := full["tagPolicies"].(map[string]any)
			if onResource {
				service = full
			}
			definition := service["serviceDef"].(map[string]any)
			definition["contextEnrichers"] = []any{map[string]any{"name": "Tags", "enricher": tagEnricherClass,
				"enricherOptions": map[string]string{"tagRetrieverClassName": "org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever"}}}
			input := Documents{Policies: encodeTagDocument(t, full), Tags: evaluatorFixture(t, "tags.json")}
			store, err := NewWithOptions("gpdb_dev", Options{DisableTagPolicyEvaluation: disabled})
			if err != nil {
				t.Fatal(err)
			}
			wantTags := onResource || !disabled
			fromAdmin, err := store.View().NeedsAdminTags(input.Policies)
			if err != nil || fromAdmin != wantTags {
				t.Fatalf("disabled=%t resource=%t: download=%t err=%v", disabled, onResource, fromAdmin, err)
			}
			if err := store.InstallUpdate(store.View(), input); err != nil {
				t.Fatal(err)
			}
			req := model.AccessRequest{User: "tag_reader", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "classified"}}}
			prepared, err := store.View().prepare(req)
			wantCount := 0
			if wantTags {
				wantCount = 1
			}
			if err != nil || len(prepared.Tags) != wantCount || store.View().UsesAdminTags() != wantTags {
				t.Errorf("disabled=%t resource=%t: assigned=%v download=%v err=%v", disabled, onResource, prepared.Tags, store.View().UsesAdminTags(), err)
			}
			result, err := store.Evaluate(req)
			if err != nil || result.IsAllowed == disabled {
				t.Errorf("disabled=%t resource=%t: allowed=%t err=%v", disabled, onResource, result.IsAllowed, err)
			}
		}
	}
}
