package policystore

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func readImplicitFixture(t *testing.T, file string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../../testdata/greenplum/plugin_options/implicit_users", file))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestImplicitUserStoreJavaDetection(t *testing.T) {
	var rows []struct {
		Name     string
		Document json.RawMessage
	}
	var expected map[string]bool
	for name, target := range map[string]any{"detection.json": &rows, "detected.json": &expected} {
		if err := json.Unmarshal(readImplicitFixture(t, name), target); err != nil {
			t.Fatal(err)
		}
	}
	if len(rows) != len(expected) || len(rows) != 37 {
		t.Fatal(len(rows), len(expected))
	}
	for _, row := range rows {
		var packet attributePacket
		if err := json.Unmarshal(row.Document, &packet); err != nil {
			t.Fatal(err)
		}
		got, err := packet.referencesAttributes()
		if want, ok := expected[row.Name]; err != nil || !ok || got != want {
			t.Errorf("%s found=%v expected=%v err=%v", row.Name, got, want, err)
		}
	}
}

func TestImplicitUserStoreEmbeddedProfiles(t *testing.T) {
	var profiles []struct {
		EffectiveConditional   *bool
		Name, Start, UserStore string
		Properties             map[string]string
		Steps                  []string
	}
	type observation struct {
		Profile, Phase    string
		PolicyVersion     int64
		CachedDeclaration bool
	}
	var oracle []observation
	for name, target := range map[string]any{"profiles.json": &profiles, "results.json": &oracle} {
		if err := json.Unmarshal(readImplicitFixture(t, name), target); err != nil {
			t.Fatal(err)
		}
	}
	expected := map[string]observation{}
	for _, row := range oracle {
		expected[row.Profile+"/"+row.Phase] = row
	}
	n := 0
	for _, profile := range profiles {
		t.Run(profile.Name, func(t *testing.T) {
			props := profile.Properties
			opts := Options{CacheFile: filepath.Join(t.TempDir(), "policies.cache"),
				EnableImplicitUserStoreEnricher: props["enable.implicit.userstore.enricher"] == "true",
				UseRangerGroups:                 props["use.rangerGroups"] == "true", UseOnlyRangerGroups: props["use.only.rangerGroups"] == "true",
				ConvertEmailToUsername: props["convert.emailToUser"] == "true"}
			if profile.EffectiveConditional != nil {
				opts.EnableImplicitUserStoreEnricher = *profile.EffectiveConditional
			}
			s, _ := NewWithOptions("gpdb_dev", opts)
			var users []byte
			if profile.UserStore != "" {
				users = readImplicitFixture(t, profile.UserStore)
			}
			hasAttr := profile.Start != "plain.json"
			hasNone := hasAttr
			for _, phase := range append([]string{"initial"}, profile.Steps...) {
				row, ok := expected[profile.Name+"/"+phase]
				if !ok {
					t.Fatal("unknown phase", phase)
				}
				n++
				var err error
				switch phase {
				case "initial":
					err = s.InstallDocuments(Documents{Policies: readImplicitFixture(t, profile.Start), UserStore: users})
				case "roles":
					err = s.InstallDocuments(Documents{Roles: []byte(`{"serviceName":"gpdb_dev","roleVersion":2,"rangerRoles":[]}`)})
				case "cache":
					s, _ = NewWithOptions("gpdb_dev", opts)
					err = s.RestoreCache()
				default:
					err = s.InstallUpdate(s.View(), Documents{Policies: readImplicitFixture(t, phase)})
				}
				if err != nil {
					t.Fatalf("%s: %v", phase, err)
				}
				if v := s.Versions().Policies; v != row.PolicyVersion {
					t.Errorf("%s version=%d Java=%d", phase, v, row.PolicyVersion)
				}
				var cached struct {
					Documents struct {
						Policies struct {
							ServiceDef struct{ ContextEnrichers []struct{ Enricher string } }
						}
					}
				}
				data, err := os.ReadFile(opts.CacheFile)
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(data, &cached); err != nil {
					t.Fatal(err)
				}
				declared := false
				for _, def := range cached.Documents.Policies.ServiceDef.ContextEnrichers {
					if def.Enricher == userEnricherClass {
						declared = true
					}
				}
				if declared != row.CachedDeclaration {
					t.Errorf("%s cache declaration=%v Java=%v", phase, declared, row.CachedDeclaration)
				}
				active, err := s.View().UserStoreSources(nil)
				if err != nil {
					t.Fatal(err)
				}
				if phase != "cache" && profile.Name == "conditional-history" && (phase == "add-ref.json" || phase == "delete-ref.json" || phase == "unrelated.json") && len(active) != 0 {
					t.Error("live delta unexpectedly scheduled a user-store download")
				}
				switch phase {
				case "add-ref.json", "referenced6.json":
					hasAttr = true
				case "plain5.json", "delete-ref.json":
					hasAttr = false
				}
				if phase == "plain5.json" || phase == "referenced6.json" {
					hasNone = phase == "referenced6.json"
				}
				for name, id := range map[string]int64{"always": 58000, "attr": 58001, "none": 58002, "store": 58003} {
					req := model.AccessRequest{User: "reader", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": name}}}
					if name == "attr" && !hasAttr || name == "none" && !hasNone {
						got, err := s.Evaluate(req)
						if err != nil || got.IsAllowed || got.PolicyID != -1 || got.Reason != "" {
							t.Fatalf("%s/%s unexpected match: %+v %v", phase, name, got, err)
						}
						continue
					}
					version := int64(1)
					expectPolicyScriptDenied(t, s, req, id, &version)
				}
			}
		})
	}
	if n != len(oracle) {
		t.Fatal(n, len(oracle))
	}
}

func TestImplicitUserStorePlanningDoesNotMutateDownload(t *testing.T) {
	s, _ := NewWithOptions("gpdb_dev", Options{EnableImplicitUserStoreEnricher: true})
	packet := readImplicitFixture(t, "referenced.json")
	original := bytes.Clone(packet)
	planned, err := s.View().UserStoreSources(packet)
	if err != nil || len(planned) != 1 {
		t.Fatal(planned, err)
	}
	if !bytes.Equal(original, packet) {
		t.Fatal("source planning changed the caller's download")
	}
}
