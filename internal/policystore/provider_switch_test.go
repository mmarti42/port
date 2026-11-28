package policystore

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/geolocation"
	"github.com/mmarti42/port/internal/model"
)

// ProviderSwitchOracle checks the same declarations in the Greenplum and tag
// service definitions against the actual Ranger 2.9.0 repository.
func TestProviderSwitches(t *testing.T) {
	geoFile := filepath.Join(t.TempDir(), "geo.csv")
	if err := os.WriteFile(geoFile, []byte("FROM,TO,CODE\n1.0.0.0,1.0.0.255,EU\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, disabled := range []bool{false, true} {
		for _, tagService := range []bool{false, true} {
			for _, option := range []string{"", "false", "FaLsE", " false ", "true", "0"} {
				t.Run(fmt.Sprintf("disabled=%t/tag=%t/IsEnabled=%q", disabled, tagService, option), func(t *testing.T) {
					full := tagRepositoryDocument(t, "full.json")
					service := full
					if tagService {
						service = full["tagPolicies"].(map[string]any)
					}
					var defs []any
					for _, name := range []string{"Tag", "UserStore"} {
						const pkg = "org.apache.ranger.plugin.contextenricher."
						key := "tagRetrieverClassName"
						if name == "UserStore" {
							key = "userStoreRetrieverClassName"
						}
						opts := map[string]any{key: pkg + "RangerAdmin" + name + "Retriever"}
						if option != "" {
							opts["IsEnabled"] = option
						}
						defs = append(defs, map[string]any{"name": name, "enricher": pkg + "Ranger" + name + "Enricher", "enricherOptions": opts})
					}
					geoOpts := map[string]string{"FilePath": geoFile}
					if option != "" {
						geoOpts["IsEnabled"] = option
					}
					defs = append(defs, map[string]any{"name": "Geo", "enricher": geolocation.ProviderClass, "enricherOptions": geoOpts})
					service["serviceDef"].(map[string]any)["contextEnrichers"] = defs
					data := encodeTagDocument(t, full)
					store, err := NewWithOptions("gpdb_dev", Options{DisableContextEnrichers: disabled})
					if err != nil {
						t.Fatal(err)
					}
					enabled := !disabled && !strings.EqualFold(option, "false")
					download, err := store.View().NeedsAdminTags(data)
					if err != nil || download != enabled {
						t.Fatalf("download tags=%v err=%v", download, err)
					}
					sources, err := store.View().UserStoreSources(data)
					if err != nil || (len(sources) == 1) != enabled {
						t.Fatalf("user sources=%v err=%v", sources, err)
					}
					packet := Documents{Policies: data, Tags: evaluatorFixture(t, "tags.json"), UserStore: []byte(`{"userStoreVersion":1,"userAttrMapping":{"tag_reader":{"label":"greenplum"}}}`)}
					if err := store.InstallDocuments(packet); err != nil {
						t.Fatal(err)
					}
					req := model.AccessRequest{User: "tag_reader", AccessType: "select", ClientIPAddress: "1.0.0.1", Resource: model.AccessResource{Elements: map[string]string{"database": "classified"}}}
					p, err := store.View().prepare(req)
					want := 0
					if enabled {
						want = 1
					}
					if err != nil || len(p.Tags) != want || (p.UserStore != nil) != enabled {
						t.Fatalf("tags=%v userstore=%t err=%v", p.Tags, p.UserStore != nil, err)
					}
					if (p.Context["LOCATION_CODE"] == "EU") != enabled {
						t.Errorf("geolocation=%v", p.Context["LOCATION_CODE"])
					}
					result, err := store.Evaluate(req)
					if err != nil || result.IsAllowed != enabled {
						t.Errorf("result=%+v err=%v", result, err)
					}
					if !enabled {
						empty, _ := NewWithOptions("gpdb_dev", Options{DisableContextEnrichers: disabled})
						if err := empty.Install(data, nil); err != nil {
							t.Error("no active tag or user retriever", err)
						}
					}
				})
			}
		}
	}
}
