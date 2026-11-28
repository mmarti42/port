package policystore

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestTagUpdateIsAtomicAndVersioned(t *testing.T) {
	data, err := os.ReadFile("../../testdata/greenplum/greenplum_tags.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct{ ServiceTags json.RawMessage }
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(fixture.ServiceTags, &document); err != nil {
		t.Fatal(err)
	}
	document["tagVersion"] = json.RawMessage("9")
	tagData, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	store, _ := New("gpdb_dev")
	if err := store.Install(data, nil); err == nil || !strings.Contains(err.Error(), "ServiceTags") {
		t.Fatalf("initial load with missing assignments: %v", err)
	}
	if err := store.InstallDocuments(Documents{Policies: data, Tags: tagData}); err != nil {
		t.Fatal(err)
	}
	var req model.AccessRequest
	if err := json.Unmarshal([]byte(`{"user":"fixture_reader","accessType":"select","accessTime":"2099-01-01T12:00:00Z","resource":{"elements":{"database":"lab","schema":"public","table":"scheduled"}}}`), &req); err != nil {
		t.Fatal(err)
	}
	expectDecision(t, store, req, false)
	for _, invalid := range []string{
		`{"serviceName":"gpdb_dev","tagVersion":8}`,
		`{"serviceName":"gpdb_dev","isDelta":true,"tagVersion":10}`,
		`{"serviceName":"wrong","tagVersion":10}`,
		`{"serviceName":"gpdb_dev"}`,
	} {
		if err := store.InstallDocuments(Documents{Tags: []byte(invalid)}); err == nil {
			t.Fatalf("accepted invalid tag update %s", invalid)
		}
		expectDecision(t, store, req, false)
	}
	if err := store.InstallDocuments(Documents{Tags: []byte(`{"serviceName":"gpdb_dev","tagVersion":10}`)}); err != nil {
		t.Fatal(err)
	}
	expectDecision(t, store, req, true)
}
