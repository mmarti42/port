package policystore

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

// A materialized input is a proof about that particular decoder invocation,
// not a permanent trust bit on the filename/source or a restored generation.
func TestEmailStringOriginFollowsAcceptedGeneration(t *testing.T) {
	const base = "../../testdata/greenplum/"
	policies, err := os.ReadFile(base + "greenplum_access.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(policies, &doc); err != nil {
		t.Fatal(err)
	}
	doc["serviceDef"].(map[string]any)["contextEnrichers"] = []any{map[string]any{"name": "users", "enricher": "org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher", "enricherOptions": map[string]any{"userStoreRetrieverClassName": "org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever"}}}
	policies, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	users := []byte(`{"userStoreVersion":7,"userAttrMapping":{"true":{"_emailAddress":"alias@example.test"}},"groupAttrMapping":{},"userGroupMapping":{}}`)
	options := Options{ConvertEmailToUsername: true, CacheFile: filepath.Join(t.TempDir(), "cache.json")}
	store, err := NewWithOptions("gpdb_dev", options)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InstallDocuments(Documents{Policies: policies, UserStore: users, MaterializedUserStore: true}); err != nil {
		t.Fatal(err)
	}
	held := store.View()
	check := func(view View, known, wantSame bool) {
		t.Helper()
		prepared, err := view.PrepareAccess(model.AccessRequest{User: "alias@example.test", Action: "true", UserStringIdentity: model.FreshJavaString("alias@example.test"), ActionStringIdentity: model.JSONBooleanString(true), Resource: model.AccessResource{Elements: map[string]string{"database": "identity"}}, AccessType: "select"})
		if err != nil {
			t.Fatal(err)
		}
		same, found := prepared.request.UserStringIdentity.Same(prepared.request.ActionStringIdentity)
		if prepared.request.User != "true" || found != known || found && same != wantSame {
			t.Fatalf("email origin user=%q known=%v same=%v", prepared.request.User, found, same)
		}
		// The next permission starts from the effective user and origin.
		next, err := prepared.Next(model.AccessRequest{User: "original", Action: "true", ActionStringIdentity: prepared.request.ActionStringIdentity, Resource: prepared.request.Resource, AccessType: "select"})
		if err != nil {
			t.Fatal(err)
		}
		if same, found := prepared.request.UserStringIdentity.Same(next.request.UserStringIdentity); known && (!found || !same) {
			t.Fatal("permission discarded effective origin")
		}
	}
	check(held, true, false)
	if err := store.InstallDocuments(Documents{}); err != nil {
		t.Fatal(err)
	}
	check(store.View(), true, false)
	restored, err := NewWithOptions("gpdb_dev", options)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	check(restored.View(), true, true)
	if err := restored.InstallDocuments(Documents{}); err != nil {
		t.Fatal(err)
	}
	check(restored.View(), true, true)
	admin, err := NewWithOptions("gpdb_dev", Options{ConvertEmailToUsername: true, UserStoreFromAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.InstallDocuments(Documents{Policies: policies, UserStore: users}); err != nil {
		t.Fatal(err)
	}
	check(admin.View(), true, true)
	check(held, true, false)
	// Legacy input-only caches lack the published decoder/reference history.
	raw, err := os.ReadFile(options.CacheFile)
	if err != nil {
		t.Fatal(err)
	}
	var legacy map[string]any
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	legacy["documents"].(map[string]any)["publishedUserStores"] = false
	raw, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(options.CacheFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	old, err := NewWithOptions("gpdb_dev", options)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	check(old.View(), false, false)
	// A legacy Admin cache can reinitialize a retriever during a full update.
	// It cannot prove reference aliases until another actual publication.
	documents := legacy["documents"].(map[string]any)
	documents["userStoreOrigin"] = "admin"
	documents["normalizationSource"] = ""
	raw, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(options.CacheFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	reopen := func() *Store {
		t.Helper()
		s, err := NewWithOptions("gpdb_dev", options)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.RestoreCache(); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := reopen()
	view := s.View()
	check(view, false, false)
	pending := Documents{Policies: policies}
	if !view.RestoreAdminUserStore(&pending) {
		t.Fatal("missing cached Admin document")
	}
	if err := s.InstallUpdate(view, pending); err != nil {
		t.Fatal(err)
	}
	check(s.View(), false, false)
	check(reopen().View(), false, false)
	heldLegacy := s.View()
	admin200 := bytes.Clone(pending.UserStore)
	if !bytes.Equal(admin200, heldLegacy.state.adminUserRaw) || heldLegacy.AdminUserStoreVersion() != 7 {
		t.Fatal("control requires identical bytes at the same installed version")
	}
	if err := s.InstallUpdate(heldLegacy, Documents{UserStore: admin200}); err != nil {
		t.Fatal(err)
	}
	check(s.View(), true, true)
	check(heldLegacy, false, false)
	check(reopen().View(), true, true)
}
