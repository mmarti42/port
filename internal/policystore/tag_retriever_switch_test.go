package policystore

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestTagRetrieverSwitch(t *testing.T) {
	tags := evaluatorFixture(t, "tags.json")
	tagFile := filepath.Join(t.TempDir(), "tags.json")
	if err := os.WriteFile(tagFile, tags, 0600); err != nil {
		t.Fatal(err)
	}
	for _, onResource := range []bool{false, true} {
		for _, disabled := range []bool{false, true} {
			full := tagRepositoryDocument(t, "full.json")
			service := full["tagPolicies"].(map[string]any)
			if onResource {
				service = full
			}
			service["serviceDef"].(map[string]any)["contextEnrichers"] = []any{map[string]any{
				"name": "Tag", "enricher": tagEnricherClass, "enricherOptions": map[string]string{
					"tagRetrieverClassName": fileTagRetriever, "serviceTagsFileName": tagFile,
				},
			}}
			options := Options{DisableTagRetriever: disabled, CacheFile: filepath.Join(t.TempDir(), "pdp.json")}
			store, err := NewWithOptions("gpdb_dev", options)
			if err != nil {
				t.Fatal(err)
			}
			data := encodeTagDocument(t, full)
			if fetch, err := store.View().NeedsAdminTags(data); err != nil || fetch {
				t.Fatalf("file source must not contact Admin: %t, %v", fetch, err)
			}
			if err := store.Install(data, nil); err != nil {
				t.Fatal(err)
			}
			check := func(s *Store, allow bool) {
				t.Helper()
				req := model.AccessRequest{User: "tag_reader", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "classified"}}}
				result, err := s.Evaluate(req)
				wantID := int64(-1)
				if allow {
					wantID = 2200
				}
				if err != nil || result.IsAllowed != allow || result.PolicyID != wantID {
					t.Errorf("disabled=%t sourceOnResource=%t wantAllowed=%t wantID=%d result=%+v err=%v", disabled, onResource, allow, wantID, result, err)
				}
			}
			check(store, !disabled)
			if disabled {
				if store.Versions().Tags != -1 {
					t.Fatal("inactive retriever has a file version")
				}
				if err := store.InstallDocuments(Documents{Tags: []byte(`{"serviceName":"gpdb_dev","tagVersion":0}`)}); err != nil {
					t.Fatal(err)
				}
				check(store, false)
				if err := store.InstallDocuments(Documents{Tags: tags}); err != nil {
					t.Fatal(err)
				}
				check(store, true)
				if store.Versions().Tags != 1 {
					t.Fatal("missing explicitly supplied version")
				}
				cold, _ := NewWithOptions("gpdb_dev", options)
				if err := cold.RestoreCache(); err != nil {
					t.Fatal(err)
				}
				check(cold, true)
			}
		}
	}
	// A cached Admin assignment came from a retriever; selecting the new
	// setting on restart must not turn it into an explicit assignment.
	options := Options{CacheFile: filepath.Join(t.TempDir(), "admin.json")}
	store, _ := NewWithOptions("gpdb_dev", options)
	if err := store.InstallUpdate(store.View(), Documents{Policies: evaluatorFixture(t, "full.json"), Tags: tags}); err != nil {
		t.Fatal(err)
	}
	options.DisableTagRetriever = true
	cold, _ := NewWithOptions("gpdb_dev", options)
	if err := cold.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	if cold.Versions().Tags != -1 || cold.View().UsesAdminTags() {
		t.Fatal("disabled Admin source was republished")
	}
	if err := cold.InstallDocuments(Documents{Tags: tags}); err != nil {
		t.Fatal(err)
	}
	if cold.Versions().Tags != 1 {
		t.Fatal("explicit packet ignored after restart")
	}
}
