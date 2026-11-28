package pdprest

import (
	"encoding/json"
	"github.com/mmarti42/port/internal/policystore"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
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
			origins := observeHTTPStringIdentities(map[string]any{"user": map[string]any{"name": row.user}, "access": map[string]any{"action": row.action}})
			same, known := origins.user.Same(origins.action)
			if known != row.known || known && same != row.same {
				t.Fatalf("same=%v known=%v", same, known)
			}
		})
	}
	origins := observeHTTPStringIdentities(map[string]any{"user": map[string]any{"name": true}, "accesses": []any{map[string]any{"action": true}, map[string]any{"action": "true"}, map[string]any{}}})
	for i, want := range []bool{true, false, false} {
		same, known := origins.user.Same(origins.actions[i])
		if i < 2 && (!known || same != want) || i == 2 && known {
			t.Fatalf("multi access %d identity was lost or fabricated", i)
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
	doc["policies"] = []any{p}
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
	for _, row := range []struct {
		path, body, decision string
		status               int
	}{
		{"authorize", `{"user":{"name":true},"access":{"action":true,` + resource + `},"accesses":[{"action":"true",` + resource + `}],"context":{"serviceName":"gpdb_dev"}}`, "ALLOW", 200},
		{"authorize", `{"user":{"name":true},"access":{"action":"true",` + resource + `},"accesses":[{"action":true,` + resource + `}],"context":{"serviceName":"gpdb_dev"}}`, "DENY", 200},
		{"authorizeMulti", `{"user":{"name":true},"access":{"action":"true",` + resource + `},"accesses":[{"action":true,` + resource + `}],"context":{"serviceName":"gpdb_dev"}}`, "ALLOW", 200},
		{"authorize", `{"access":{"action":"delegate",` + resource + `},"context":{"serviceName":"gpdb_dev"}}`, "", 400},
		{"authorize", `{"user":{"name":"delegate"},"access":{"action":"delegate",` + resource + `},"context":{"serviceName":"gpdb_dev"}}`, "DENY", 200},
	} {
		t.Run(row.path+row.decision, func(t *testing.T) {
			request := httptest.NewRequest("POST", "/authz/v1/"+row.path, strings.NewReader(row.body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			var actual struct{ Decision string }
			if err := json.Unmarshal(response.Body.Bytes(), &actual); err != nil {
				t.Fatal(err)
			}
			if response.Code != row.status || actual.Decision != row.decision {
				t.Fatalf("%d %s", response.Code, response.Body.String())
			}
		})
	}
}
