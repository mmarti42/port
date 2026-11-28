package policystore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

// Each configured RangerTagEnricher writes the request's tags. Its last
// invocation wins, including when that source returned no assignments.
func TestTagFileAndAdminSourcesKeepDeclarationOrder(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/greenplum_tags.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "local.json"), fixture["serviceTags"], 0600); err != nil {
		t.Fatal(err)
	}
	var resourceDef map[string]json.RawMessage
	if err := json.Unmarshal(fixture["serviceDef"], &resourceDef); err != nil {
		t.Fatal(err)
	}
	local := `{"enricher":"org.apache.ranger.plugin.contextenricher.RangerTagEnricher","enricherOptions":{"tagRetrieverClassName":"org.apache.ranger.plugin.contextenricher.RangerFileBasedTagRetriever","serviceTagsFileName":"/local.json"}}`
	admin := `{"enricher":"org.apache.ranger.plugin.contextenricher.RangerTagEnricher","enricherOptions":{"tagRetrieverClassName":"org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever"}}`
	var req model.AccessRequest
	if err := json.Unmarshal([]byte(`{"user":"fixture_reader","accessType":"select","accessTime":"2025-02-01T00:00:00Z","resource":{"elements":{"database":"lab","schema":"public","table":"scheduled"}}}`), &req); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		first, last string
		expectAllow bool
	}{{local, admin, true}, {admin, local, false}} {
		resourceDef["contextEnrichers"] = json.RawMessage("[" + tc.first + "," + tc.last + "]")
		fixture["serviceDef"], err = json.Marshal(resourceDef)
		if err != nil {
			t.Fatal(err)
		}
		policies, err := json.Marshal(fixture)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := NewWithOptions("gpdb_dev", Options{TagResourceDir: root})
		need, err := s.View().NeedsAdminTags(policies)
		if err != nil || !need {
			t.Fatal(need, err)
		}
		if err := s.InstallUpdate(s.View(), Documents{Policies: policies, Tags: []byte(`{"serviceName":"gpdb_dev","tagVersion":2}`)}); err != nil {
			t.Fatal(err)
		}
		got, err := s.Evaluate(req)
		if err != nil || got.IsAllowed != tc.expectAllow || s.Versions().Tags != 2 {
			t.Fatal(got, s.Versions(), err)
		}
	}
}
