package policystore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func userDefinition(name, options string) string {
	return `{"name":` + fmt.Sprintf("%q", name) + `,"enricher":"` + userEnricherClass + `","enricherOptions":` + options + `}`
}
func multiDefinition(name string) string {
	return userDefinition(name, `{"userStoreRetrieverClassName":"`+multiUserRetriever+`","retriever0_api":"attrName=origin,userStoreURL=https://not-opened.invalid/`+name+`"}`)
}
func userPolicies(version int, resource, tag string, condition bool) []byte {
	def := map[string]any{"name": "greenplum", "resources": []any{map[string]any{"name": "database"}}, "accessTypes": []any{map[string]any{"name": "select"}}}
	if resource != "" {
		def["contextEnrichers"] = json.RawMessage("[" + resource + "]")
	}
	item := map[string]any{"users": []string{"admin", "multi", "alice", "bob"}, "accesses": []any{map[string]any{"type": "select"}}}
	if condition {
		def["policyConditions"] = []any{map[string]any{"name": "C", "evaluator": "org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}}
		item["conditions"] = []any{map[string]any{"type": "C", "values": []string{`USER.origin == 'ctx-multi' && (IS_IN_GROUP('admin-group') || IS_IN_GROUP('multi-group'))`}}}
	}
	doc := map[string]any{"serviceName": "gp", "policyVersion": version, "serviceDef": def, "policies": []any{map[string]any{"id": 1, "resources": map[string]any{"database": map[string]any{"values": []string{"db"}}}, "policyItems": []any{item}}}}
	if tag != "" {
		doc["tagPolicies"] = map[string]any{"serviceName": "tags", "serviceDef": map[string]any{"name": "tag", "resources": []any{map[string]any{"name": "tag"}}, "accessTypes": []any{map[string]any{"name": "greenplum-select"}}, "contextEnrichers": json.RawMessage("[" + tag + "]")}, "policies": []any{}}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return raw
}
func adminUsers(version int, origin string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"userStoreVersion":%d,"userAttrMapping":{"admin":{"_emailAddress":"mail@corp","origin":%q}},"groupAttrMapping":{},"userGroupMapping":{"admin":["admin-group"]}}`, version, origin))
}
func multiUsers(version int) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"userStoreVersion":%d,"userAttrMapping":{"multi":{"_emailAddress":"mail@corp","origin":"ctx-multi"},"admin":{"origin":"ctx-multi"}},"groupAttrMapping":{},"userGroupMapping":{"multi":["multi-group"],"admin":["wrong-context-group"]}}`, version))
}
func usersRequest() model.AccessRequest {
	return model.AccessRequest{User: "mail@corp", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "db"}}}
}
func checkPreparedUser(t *testing.T, v View, user, group, origin string) {
	t.Helper()
	request, err := v.prepare(usersRequest())
	if err != nil {
		t.Fatal(err)
	}
	if request.User != user || !reflect.DeepEqual(request.UserGroups, []string{group}) {
		t.Fatalf("normalization user=%q groups=%v; want %s/%s", request.User, request.UserGroups, user, group)
	}
	if origin == "" {
		if request.UserStore != nil {
			t.Fatal("null final USERSTORE was replaced by normalization data")
		}
		return
	}
	if request.UserStore == nil || request.UserStore.UserAttrMapping[user]["origin"] != origin {
		t.Fatalf("context source differs: %+v", request.UserStore)
	}
}

func TestUserStoreSourceDeclarationsAndOptionOrder(t *testing.T) {
	admin := userDefinition("admin", `{"userStoreRetrieverClassName":"org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever"}`)
	options := `{"userStoreRetrieverClassName":"` + multiUserRetriever + `","retrieverAa_api":"attrName=a","retrieverBB_api":"attrName=b"}`
	doc := userPolicies(1, multiDefinition("resource"), admin+","+userDefinition("tag", options), false)
	sources, err := (View{}).UserStoreSources(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 3 || sources[0].Key != "" || sources[1].Key == "" || sources[2].Key == "" || sources[1].Key == sources[2].Key {
		t.Fatal(sources)
	}
	if !reflect.DeepEqual(sources[1].OptionOrder, []string{"userStoreRetrieverClassName", "retrieverAa_api", "retrieverBB_api"}) {
		t.Fatal(sources[1].OptionOrder)
	}
	again, err := (View{}).UserStoreSources(doc)
	if err != nil || !reflect.DeepEqual(again, sources) {
		t.Fatal("unstable source identity", err)
	}
	changed := bytes.Replace(doc, []byte(`"retrieverAa_api":"attrName=a","retrieverBB_api":"attrName=b"`), []byte(`"retrieverBB_api":"attrName=b","retrieverAa_api":"attrName=a"`), 1)
	other, err := (View{}).UserStoreSources(changed)
	if err != nil {
		t.Fatal(err)
	}
	if other[1].Key == sources[1].Key {
		t.Fatal("option order was omitted from multi-source identity")
	}
	if other[2].Key != sources[2].Key {
		t.Fatal("changing a tag source changed an unrelated resource source")
	}
	if implicit, err := (View{}).UserStoreSources(nil); err != nil || len(implicit) != 1 || implicit[0].Key != "" {
		t.Fatal(implicit, err)
	}
	if _, err := (View{}).UserStoreSources([]byte("{")); err == nil {
		t.Fatal("accepted invalid header")
	}
}

func TestMixedUserStorePublicationsContextAndCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policies.cache")
	options := Options{UserStoreFromAdmin: true, ConvertEmailToUsername: true, UseRangerGroups: true, UseOnlyRangerGroups: true, CacheFile: path}
	s, _ := NewWithOptions("gp", options)
	admin := userDefinition("admin", `{"userStoreRetrieverClassName":"org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever"}`)
	policies := userPolicies(1, admin+","+multiDefinition("multi"), "", true)
	sources, err := s.View().UserStoreSources(policies)
	if err != nil {
		t.Fatal(err)
	}
	key := sources[1].Key
	input := Documents{Policies: policies, UserStore: adminUsers(5, "admin-old"), MultiUserStores: map[string]json.RawMessage{key: multiUsers(100000)}}
	if err = s.InstallDocuments(input); err != nil {
		t.Fatal(err)
	}
	old := s.View()
	checkPreparedUser(t, old, "multi", "multi-group", "ctx-multi")
	expectDecision(t, s, usersRequest(), true)
	if err = s.InstallDocuments(Documents{UserStore: adminUsers(6, "admin-new"), MultiUserStores: map[string]json.RawMessage{key: multiUsers(100000)}}); err != nil {
		t.Fatal(err)
	}
	checkPreparedUser(t, s.View(), "admin", "admin-group", "ctx-multi")
	expectDecision(t, s, usersRequest(), true)
	checkPreparedUser(t, old, "multi", "multi-group", "ctx-multi")
	if version := s.View().AdminUserStoreVersion(); version != 6 {
		t.Fatal(version)
	}
	if version := s.View().Versions().UserStore; version != 6 {
		t.Fatal("normalization version is not the last published store", version)
	}
	roles := []byte(`{"serviceName":"gp","roleVersion":1,"rangerRoles":[{"name":"r","users":[{"name":"admin"}],"options":{"x":{"nested":true}}}]}`)
	if err = s.InstallDocuments(Documents{Roles: roles}); err != nil {
		t.Fatal(err)
	}
	checkPreparedUser(t, s.View(), "admin", "admin-group", "ctx-multi")
	copy := s.View().RolesDocument()
	copy.RangerRoles[0].Users[0].Name = "changed"
	copy.RangerRoles[0].Options["x"][0] = '!'
	if s.View().RolesDocument().RangerRoles[0].Users[0].Name != "admin" || !json.Valid(s.View().RolesDocument().RangerRoles[0].Options["x"]) {
		t.Fatal("RolesDocument shares mutable state")
	}
	loaded, _ := NewWithOptions("gp", options)
	if err = loaded.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	checkPreparedUser(t, loaded.View(), "admin", "admin-group", "ctx-multi")
	if loaded.View().normalizationKeyForTest() != s.View().normalizationKeyForTest() {
		t.Fatal("normalization source changed on restore")
	}
	raw := loaded.View().MultiUserDocument(key)
	raw[0] = '!'
	if !json.Valid(loaded.View().MultiUserDocument(key)) {
		t.Fatal("MultiUserDocument shares mutable bytes")
	}
	sourceCopy, _ := loaded.View().UserStoreSources(nil)
	*sourceCopy[1].Options["retriever0_api"] = "changed"
	sourceCopy[1].OptionOrder[0] = "changed"
	unchanged, _ := loaded.View().UserStoreSources(nil)
	if *unchanged[1].Options["retriever0_api"] == "changed" || unchanged[1].OptionOrder[0] == "changed" {
		t.Fatal("source declarations share mutable state")
	}
	if err = loaded.InstallDocuments(Documents{MultiUserStores: map[string]json.RawMessage{key: json.RawMessage("null")}}); err != nil {
		t.Fatal(err)
	}
	checkPreparedUser(t, loaded.View(), "admin", "admin-group", "")
	if loaded.View().MultiUserDocument(key) != nil {
		t.Fatal("null source exposed a document")
	}
	if got, err := loaded.Evaluate(usersRequest()); err != nil || got.IsAllowed {
		t.Fatal("null final context authorized through the normalization store", got, err)
	}
	cacheBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(cacheBytes, []byte(`"normalizationSource"`)) {
		t.Fatal("cache omitted normalization identity")
	}
}
func (v View) normalizationKeyForTest() string { return v.state.normalizationKey }

func TestMultiSourceReplacementNullAndPerSourceVersions(t *testing.T) {
	options := Options{UserStoreFromAdmin: true, ConvertEmailToUsername: true, UseRangerGroups: true, UseOnlyRangerGroups: true, CacheFile: filepath.Join(t.TempDir(), "multi.cache")}
	s, _ := NewWithOptions("gp", options)
	policies := userPolicies(1, multiDefinition("resource"), multiDefinition("tag"), false)
	sources, err := s.View().UserStoreSources(policies)
	if err != nil {
		t.Fatal(err)
	}
	a, b := sources[0].Key, sources[1].Key
	if err = s.InstallDocuments(Documents{Policies: policies, MultiUserStores: map[string]json.RawMessage{a: adminUsers(100, "tag"), b: multiUsers(200)}}); err != nil {
		t.Fatal(err)
	}
	if s.View().AdminUserStoreVersion() != -1 {
		t.Fatal("multi-only store exposed a synthetic Admin version")
	}
	old := s.View()
	checkPreparedUser(t, old, "multi", "multi-group", "ctx-multi")
	if err = s.InstallDocuments(Documents{MultiUserStores: map[string]json.RawMessage{a: adminUsers(101, "tag-new"), b: multiUsers(200)}}); err != nil {
		t.Fatal(err)
	}
	checkPreparedUser(t, s.View(), "admin", "admin-group", "ctx-multi")
	if s.View().state.normalizationKey != a {
		t.Fatal("wrong last-published source identity")
	}
	loaded, _ := NewWithOptions("gp", options)
	if err = loaded.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	checkPreparedUser(t, loaded.View(), "admin", "admin-group", "ctx-multi")
	if loaded.View().state.normalizationKey != a {
		t.Fatal("cache restored the last declaration instead of the last publication")
	}
	if err = s.InstallDocuments(Documents{MultiUserStores: map[string]json.RawMessage{a: adminUsers(102, "tag-new")}}); err == nil {
		t.Fatal("full replacement silently retained omitted source")
	}
	if !bytes.Equal(old.MultiUserDocument(b), s.View().MultiUserDocument(b)) {
		t.Fatal("failed round altered a published source")
	}
	if err = s.InstallDocuments(Documents{MultiUserStores: map[string]json.RawMessage{a: adminUsers(102, "tag-new"), b: nil}}); err != nil {
		t.Fatal(err)
	}
	checkPreparedUser(t, s.View(), "admin", "admin-group", "")
	if err = s.InstallDocuments(Documents{MultiUserStores: map[string]json.RawMessage{a: adminUsers(101, "old"), b: nil}}); err == nil {
		t.Fatal("accepted stale version for the same source")
	}
	changed := userPolicies(2, multiDefinition("new-resource"), "", false)
	newSources, _ := s.View().UserStoreSources(changed)
	if err = s.InstallDocuments(Documents{Policies: changed, MultiUserStores: map[string]json.RawMessage{newSources[0].Key: multiUsers(1)}}); err != nil {
		t.Fatal("compared versions across source identities", err)
	}
	adminPolicy := userPolicies(3, "", "", false)
	if err = s.InstallDocuments(Documents{Policies: adminPolicy, UserStore: adminUsers(2, "ordinary Admin")}); err != nil {
		t.Fatal("compared Admin version to a synthetic multi-source version", err)
	}
	if s.View().AdminUserStoreVersion() != 2 {
		t.Fatal(s.View().AdminUserStoreVersion())
	}
}

func TestExplicitMaterializedUserStoreFallbackAndInvalidRound(t *testing.T) {
	policies := userPolicies(1, multiDefinition("multi"), "", false)
	s, _ := NewWithOptions("gp", Options{ConvertEmailToUsername: true, UseRangerGroups: true, UseOnlyRangerGroups: true})
	if err := s.InstallDocuments(Documents{Policies: policies, UserStore: multiUsers(9)}); err != nil {
		t.Fatal(err)
	}
	checkPreparedUser(t, s.View(), "multi", "multi-group", "ctx-multi")
	if s.View().AdminUserStoreVersion() != -1 {
		t.Fatal("materialized multi fallback requested Admin")
	}
	sources, _ := s.View().UserStoreSources(nil)
	key := sources[0].Key
	if err := s.InstallDocuments(Documents{MultiUserStores: map[string]json.RawMessage{key: json.RawMessage(`"invalid"`)}}); err == nil {
		t.Fatal("accepted malformed materialized source")
	}
	checkPreparedUser(t, s.View(), "multi", "multi-group", "ctx-multi")
	if err := s.InstallDocuments(Documents{MultiUserStores: map[string]json.RawMessage{"": multiUsers(1)}}); err == nil || !strings.Contains(err.Error(), "Admin key") {
		t.Fatal(err)
	}
}

func TestUserStoreProvenanceManualOverrideAndAdminReset(t *testing.T) {
	s, _ := New("gp") // ordinary refresher callers need no special Options flag
	policies := userPolicies(1, "", "", false)
	if err := s.InstallUpdate(s.View(), Documents{Policies: policies, UserStore: adminUsers(90000, "initial")}); err != nil {
		t.Fatal(err)
	}
	if s.View().AdminUserStoreVersion() != 90000 || s.View().HasUserStoreDocument(adminUsers(90000, "initial")) {
		t.Fatal("Admin endpoint lacks provenance")
	}
	if err := s.InstallUpdate(s.View(), Documents{MaterializedUserStore: true}); err != nil {
		t.Fatal(err)
	}
	if s.View().AdminUserStoreVersion() != 90000 {
		t.Fatal("flag without document changed provenance")
	}
	manual := adminUsers(2, "manual")
	if err := s.InstallDocuments(Documents{UserStore: manual, MaterializedUserStore: true}); err != nil {
		t.Fatal("compared manual version with Admin namespace", err)
	}
	if s.View().AdminUserStoreVersion() != -1 || !s.View().HasUserStoreDocument(manual) {
		t.Fatal("manual document was exposed as an Admin version")
	}
	if err := s.InstallUpdate(s.View(), Documents{UserStore: adminUsers(1, "stale file"), MaterializedUserStore: true}); err == nil || !s.View().HasUserStoreDocument(manual) {
		t.Fatal("an older snapshot from the same materialized source replaced its active version")
	}
	admin := adminUsers(1, "from endpoint")
	if err := s.InstallUpdate(s.View(), Documents{UserStore: admin}); err != nil {
		t.Fatal("compared Admin version with a manual document", err)
	}
	if s.View().AdminUserStoreVersion() != 1 || s.View().HasUserStoreDocument(admin) {
		t.Fatal("Admin provenance did not return")
	}
	if err := s.InstallDocuments(Documents{UserStore: admin, MaterializedUserStore: true}); err != nil {
		t.Fatal(err)
	}
	if s.View().AdminUserStoreVersion() != -1 || !s.View().HasUserStoreDocument(admin) {
		t.Fatal("equal bytes prevented an explicit provenance switch")
	}

	options := Options{UserStoreFromAdmin: true, ConvertEmailToUsername: true, UseRangerGroups: true, UseOnlyRangerGroups: true, CacheFile: filepath.Join(t.TempDir(), "provenance.cache")}
	mixed, _ := NewWithOptions("gp", options)
	adminDef := userDefinition("admin", `{"userStoreRetrieverClassName":"org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever"}`)
	policy := userPolicies(1, adminDef+","+multiDefinition("multi"), "", false)
	sources, _ := mixed.View().UserStoreSources(policy)
	key := sources[1].Key
	if err := mixed.InstallUpdate(mixed.View(), Documents{Policies: policy, UserStore: adminUsers(500, "admin"), MultiUserStores: map[string]json.RawMessage{key: multiUsers(1700000000)}}); err != nil {
		t.Fatal(err)
	}
	if err := mixed.InstallDocuments(Documents{UserStore: multiUsers(2), MaterializedUserStore: true}); err != nil {
		t.Fatal(err)
	}
	checkPreparedUser(t, mixed.View(), "multi", "multi-group", "ctx-multi")
	if mixed.View().AdminUserStoreVersion() != -1 {
		t.Fatal("mixed manual override exposed an Admin version")
	}
	loaded, _ := NewWithOptions("gp", options)
	if err := loaded.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	if !loaded.View().HasUserStoreDocument(multiUsers(2)) || loaded.View().AdminUserStoreVersion() != -1 {
		t.Fatal("manual override provenance was lost in cache")
	}
	if err := loaded.InstallUpdate(loaded.View(), Documents{UserStore: adminUsers(1, "new")}); err != nil {
		t.Fatal(err)
	}
	checkPreparedUser(t, loaded.View(), "admin", "admin-group", "ctx-multi")
	if loaded.View().AdminUserStoreVersion() != 1 {
		t.Fatal("mixed Admin restart did not reset conditional version")
	}
}

func TestEmptyUserStoreContextIsJavaNull(t *testing.T) {
	admin := userDefinition("admin", `{"userStoreRetrieverClassName":"org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever"}`)
	for _, mixed := range []bool{false, true} {
		definition := multiDefinition("null")
		if mixed {
			definition = admin + "," + definition
		}
		policy := userPolicies(1, definition, "", true)
		oldExpr, _ := json.Marshal(`USER.origin == 'ctx-multi' && (IS_IN_GROUP('admin-group') || IS_IN_GROUP('multi-group'))`)
		newExpr, _ := json.Marshal(`ctx.getRequestContextAttribute('USERSTORE') === null`)
		policy = bytes.Replace(policy, oldExpr, newExpr, 1)
		s, _ := New("gp")
		sources, err := s.View().UserStoreSources(policy)
		if err != nil {
			t.Fatal(err)
		}
		input := Documents{Policies: policy, MultiUserStores: map[string]json.RawMessage{sources[len(sources)-1].Key: json.RawMessage("null")}}
		if mixed {
			input.UserStore = adminUsers(5, "admin")
		}
		if err = s.InstallDocuments(input); err != nil {
			t.Fatal(err)
		}
		request := model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "db"}}, Context: map[string]any{"USERSTORE": "supplied"}}
		prepared, err := s.View().prepare(request)
		if err != nil || prepared.Context["USERSTORE"] != nil {
			t.Fatalf("typed null escaped: %#v %v", prepared.Context["USERSTORE"], err)
		}
		expectDecision(t, s, request, true)
	}
}
