package policystore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func evaluatorFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../../testdata/greenplum/evaluator-state", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// EvaluatorStateOracle feeds exactly these snapshots, deltas and sequential
// requests to the unmodified release engine and checks its evaluator identities.
func TestDeltaEvaluatorState(t *testing.T) {
	var suite struct {
		Queries map[string]struct {
			Database, User, Permission string
			PolicyType                 int
		}
		Stages []struct {
			Input   string
			Version int
			Checks  [][2]json.RawMessage
		}
	}
	if err := json.Unmarshal(evaluatorFixture(t, "checks.json"), &suite); err != nil {
		t.Fatal(err)
	}
	store, err := New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	for i, stage := range suite.Stages {
		input := Documents{Policies: evaluatorFixture(t, stage.Input)}
		if stage.Version != 0 {
			var full map[string]json.RawMessage
			if err := json.Unmarshal(input.Policies, &full); err != nil {
				t.Fatal(err)
			}
			full["policyVersion"], _ = json.Marshal(stage.Version)
			input.Policies, err = json.Marshal(full)
			if err != nil {
				t.Fatal(err)
			}
		}
		if i == 0 {
			input.Tags = evaluatorFixture(t, "tags.json")
		}
		if err := store.InstallUpdate(store.View(), input); err != nil {
			t.Fatalf("%s: %v", stage.Input, err)
		}
		for _, check := range stage.Checks {
			var name string
			var id int64
			if err := json.Unmarshal(check[0], &name); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(check[1], &id); err != nil {
				t.Fatal(err)
			}
			query, ok := suite.Queries[name]
			if !ok {
				t.Fatalf("undefined query %s", name)
			}
			req := model.AccessRequest{Resource: model.AccessResource{Elements: map[string]string{"database": query.Database}}, User: query.User, AccessType: query.Permission}
			var result model.AccessResult
			if query.PolicyType == 0 {
				result, err = store.Evaluate(req)
			} else {
				var typed model.TransformResult
				typed, err = store.EvaluateTransform(req, query.PolicyType)
				result = typed.AccessResult
			}
			if err != nil || result.PolicyID != id || result.IsAllowed != (id >= 0) {
				t.Errorf("stage %d %s/%s: expected %d, got %d allowed=%t error=%v", i, stage.Input, name, id, result.PolicyID, result.IsAllowed, err)
			}
		}
	}
}

func TestDeltaDefinitionAndRestoredCache(t *testing.T) {
	options := Options{CacheFile: filepath.Join(t.TempDir(), "cache.json")}
	store, err := NewWithOptions("gpdb_dev", options)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InstallDocuments(Documents{Policies: evaluatorFixture(t, "full.json"), Tags: evaluatorFixture(t, "tags.json")}); err != nil {
		t.Fatal(err)
	}
	prior := store.View()
	update := evaluatorFixture(t, "schema.json")
	// An Admin service-definition event requires a full download and must not
	// partially publish a generation.
	var invalid map[string]any
	if err := json.Unmarshal(update, &invalid); err != nil {
		t.Fatal(err)
	}
	invalid["policyDeltas"].([]any)[0].(map[string]any)["changeType"] = 3
	bad, err := json.Marshal(invalid)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InstallUpdate(prior, Documents{Policies: bad}); err == nil || store.View().state != prior.state {
		t.Fatal("accepted or partially published service-definition event")
	}
	invalid["policyDeltas"] = []any{}
	delete(invalid, "securityZones")
	bad, err = json.Marshal(invalid)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InstallUpdate(prior, Documents{Policies: bad}); err == nil || store.View().state != prior.state {
		t.Fatal("accepted or partially published empty policy delta without zones")
	}
	if err := store.InstallUpdate(prior, Documents{Policies: update}); err != nil {
		t.Fatal(err)
	}
	clone := store.View()
	restarted, err := NewWithOptions("gpdb_dev", options)
	if err != nil {
		t.Fatal(err)
	}
	if err = restarted.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	var checks struct {
		Databases               []string
		Prior, Cloned, Restored []int64
	}
	if err := json.Unmarshal(evaluatorFixture(t, "schema-checks.json"), &checks); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []struct {
		name string
		view View
		ids  []int64
	}{
		{"prior", prior, checks.Prior}, {"cloned", clone, checks.Cloned}, {"restored", restarted.View(), checks.Restored},
	} {
		for i, db := range checks.Databases {
			req := model.AccessRequest{Resource: model.AccessResource{Elements: map[string]string{"database": db}}, User: "reader", AccessType: "select"}
			got, err := stage.view.Evaluate(req)
			if err != nil || got.PolicyID != stage.ids[i] || got.IsAllowed != (stage.ids[i] >= 0) {
				t.Errorf("%s/%s: expected %d, got %+v, err %v", stage.name, db, stage.ids[i], got, err)
			}
		}
	}
}

func TestDeltaAuditAndTagAssociationAfterCacheRestore(t *testing.T) {
	options := Options{CacheFile: filepath.Join(t.TempDir(), "cache.json")}
	store, err := NewWithOptions("gpdb_dev", options)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InstallDocuments(Documents{Policies: evaluatorFixture(t, "audit-full.json"), Tags: evaluatorFixture(t, "tags.json")}); err != nil {
		t.Fatal(err)
	}
	prior := store.View()
	if err := store.InstallUpdate(prior, Documents{Policies: evaluatorFixture(t, "audit-delta.json")}); err != nil {
		t.Fatal(err)
	}
	restored, err := NewWithOptions("gpdb_dev", options)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	tag := restored.View().state.policySource.TagPolicies
	if tag.AuditMode == nil || *tag.AuditMode != "audit-all" || tag.ServiceConfig != nil {
		t.Fatalf("unexpected tag cache header: audit=%v, config=%v", tag.AuditMode, tag.ServiceConfig)
	}
	type decision struct {
		ID      int64
		Audited bool
	}
	var checks struct {
		Queries                 []struct{ Database, User string }
		Prior, Cloned, Restored []decision
	}
	if err := json.Unmarshal(evaluatorFixture(t, "audit-checks.json"), &checks); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []struct {
		name     string
		view     View
		expected []decision
	}{
		{"prior", prior, checks.Prior}, {"cloned", store.View(), checks.Cloned}, {"restored", restored.View(), checks.Restored},
	} {
		for i, q := range checks.Queries {
			req := model.AccessRequest{Resource: model.AccessResource{Elements: map[string]string{"database": q.Database}}, User: q.User, AccessType: "select"}
			got, err := stage.view.Evaluate(req)
			want := stage.expected[i]
			if err != nil || got.PolicyID != want.ID || got.IsAudited != want.Audited || got.IsAllowed != (want.ID >= 0) {
				t.Errorf("%s/%s expected %+v got %+v err %v", stage.name, q.Database, want, got, err)
			}
		}
	}
}
