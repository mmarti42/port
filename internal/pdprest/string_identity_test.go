package pdprest

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

func TestHTTPTokenStringOrigins(t *testing.T) {
	for _, row := range []struct {
		name         string
		user, action any
		known, same  bool
	}{
		{"Boolean true", true, true, true, true},
		{"Boolean false", false, false, true, true},
		{"independent strings", "true", "true", true, false},
		{"Boolean and string", true, "true", true, false},
		{"number tokens", json.Number("1"), json.Number("1"), true, false},
		{"empty decoder strings", "", "", true, true},
		{"null action", "a", nil, false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			origins := observeHTTPStringIdentities(map[string]any{"user": map[string]any{"name": row.user}, "access": map[string]any{"action": row.action}}, model.BeginHTTPStringRead())
			same, known := origins.user.Same(origins.action)
			if known != row.known || known && same != row.same {
				t.Fatalf("same=%v known=%v", same, known)
			}
		})
	}
	origins := observeHTTPStringIdentities(map[string]any{"user": map[string]any{"name": true}, "accesses": []any{map[string]any{"action": true}, map[string]any{"action": "true"}, map[string]any{}}}, model.BeginHTTPStringRead())
	for i, want := range []bool{true, false, false} {
		same, known := origins.user.Same(origins.actions[i])
		if i < 2 && (!known || same != want) || i == 2 && known {
			t.Fatalf("multi access %d identity was lost or fabricated", i)
		}
	}
}

// A name-mapping refresh can overlap the request body read.
func TestJavaScriptDenialAcrossUserStoreRefresh(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/requestscripts/email-origins/policies.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["serviceDef"].(map[string]any)["contextEnrichers"] = []any{map[string]any{
		"name": "users", "enricher": "org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher",
		"enricherOptions": map[string]string{"userStoreRetrieverClassName": "org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever"},
	}}
	policies, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	store, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{ConvertEmailToUsername: true})
	if err != nil {
		t.Fatal(err)
	}
	sources, err := store.View().UserStoreSources(policies)
	if err != nil || len(sources) != 1 || sources[0].Key == "" {
		t.Fatalf("MultiSource declaration: %v, %v", sources, err)
	}
	users := func(version int) map[string]json.RawMessage {
		return map[string]json.RawMessage{sources[0].Key: json.RawMessage(fmt.Sprintf(`{"userStoreVersion":%d,"userAttrMapping":{"true":{"_emailAddress":"alias@example.test"}}}`, version))}
	}
	if err := store.InstallDocuments(policystore.Documents{Policies: policies, MultiUserStores: users(1)}); err != nil {
		t.Fatal(err)
	}
	handler, err := New(store, "gpdb_dev", func(*http.Request) string { return "delegate" }, map[string][]string{"gpdb_dev": {"delegate"}})
	if err != nil {
		t.Fatal(err)
	}
	post := func(body io.Reader) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/authz/v1/authorize", body)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	const body = `{"user":{"name":"alias@example.test"},"access":{"action":"true","permissions":["select"],"resource":{"name":"database:identity"}},"context":{"serviceName":"gpdb_dev"}}`
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- post(reader) }()
	if _, err := io.WriteString(writer, body); err != nil {
		t.Fatal(err)
	}
	if err := store.InstallDocuments(policystore.Documents{MultiUserStores: users(2)}); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	for _, response := range []*httptest.ResponseRecorder{<-done, post(strings.NewReader(body))} {
		var result authz.Result
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		access := result.Permissions["select"].Access
		if response.Code != http.StatusOK || result.Decision != "DENY" || result.Reason != "JavaScript execution is disabled" ||
			access.Policy.ID != 62000 || access.Policy.Version == nil || *access.Policy.Version != 1 || access.Reason != result.Reason {
			t.Fatalf("decision across user-store refresh: %d %s", response.Code, response.Body)
		}
	}
}

func TestHTTPIdentityUsesBoundDTOOnly(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/requestscripts/string-identities/policies.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	p := doc["policies"].([]any)[3].(map[string]any)
	p["resources"].(map[string]any)["database"].(map[string]any)["values"] = []string{"identity"}
	grant := model.Policy{ID: 61004, Resources: map[string]model.PolicyResource{"database": {Values: []string{"plain"}}}, PolicyItems: []model.PolicyItem{{Groups: []string{"public"}, Accesses: []model.PolicyItemAccess{{Type: "select"}}}}}
	doc["policies"] = []any{p, grant}
	raw, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	store, _ := policystore.New("gpdb_dev")
	if err := store.Install(raw, nil); err != nil {
		t.Fatal(err)
	}
	handler, err := New(store, "gpdb_dev", func(*http.Request) string { return "delegate" }, map[string][]string{"gpdb_dev": {"delegate"}})
	if err != nil {
		t.Fatal(err)
	}
	const resource = `"resource":{"name":"database:identity"},"permissions":["select"]`
	const plain = `"resource":{"name":"database:plain"},"permissions":["select"]`
	for _, row := range []struct {
		path, body, decision string
		status               int
	}{
		{"authorize", `{"user":{"name":true},"access":{"action":true,` + resource + `},"accesses":[{"action":"true",` + plain + `}],"context":{"serviceName":"gpdb_dev"}}`, "DENY", 200},
		{"authorize", `{"user":{"name":true},"access":{"action":"true",` + plain + `},"accesses":[{"action":true,` + resource + `}],"context":{"serviceName":"gpdb_dev"}}`, "ALLOW", 200},
		{"authorizeMulti", `{"user":{"name":true},"access":{"action":"true",` + plain + `},"accesses":[{"action":true,` + resource + `}],"context":{"serviceName":"gpdb_dev"}}`, "DENY", 200},
		{"authorize", `{"access":{"action":"delegate",` + resource + `},"context":{"serviceName":"gpdb_dev"}}`, "", 400},
		{"authorize", `{"user":{"name":"delegate"},"access":{"action":"delegate",` + resource + `},"context":{"serviceName":"gpdb_dev"}}`, "DENY", 200},
	} {
		t.Run(row.path+row.decision, func(t *testing.T) {
			request := httptest.NewRequest("POST", "/authz/v1/"+row.path, strings.NewReader(row.body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			var actual struct{ Decision, Reason string }
			if err := json.Unmarshal(response.Body.Bytes(), &actual); err != nil {
				t.Fatal(err)
			}
			if response.Code != row.status || actual.Decision != row.decision || row.decision == "DENY" && actual.Reason != "JavaScript execution is disabled" {
				t.Fatalf("%d %s", response.Code, response.Body.String())
			}
		})
	}
}
