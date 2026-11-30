package refresher

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/pdprest"
	"github.com/mmarti42/port/internal/policystore"
)

func userSourcePolicy(version int, retrievers string) []byte {
	return []byte(fmt.Sprintf(`{"serviceName":"gp","policyVersion":%d,"serviceDef":{"name":"greenplum",
	"resources":[{"name":"database"}],"accessTypes":[{"name":"select"}],"contextEnrichers":[%s],
	"policyConditions":[{"name":"clearance","evaluator":"org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}]},
	"policies":[{"id":57,"resources":{"database":{"values":["db"]}},"policyItems":[{"groups":["public"],"accesses":[{"type":"select"}],
	"conditions":[{"type":"clearance","values":["String(GET_USER_ATTR('clearance')) === 'approved'"]}]}]}]}`, version, retrievers))
}

func assertUserAccess(t *testing.T, store *policystore.Store, approved bool) {
	t.Helper()
	h, err := pdprest.New(store, "gp", func(*http.Request) string { return "alice" }, nil)
	if err != nil {
		t.Fatal(err)
	}
	const body = `{"context":{"serviceName":"gp"},"user":{"name":"alice"},"access":{"resource":{"name":"database:db"},"permissions":["select"]}}`
	rec := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/authz/v1/authorize", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, request)
	var res authz.Result
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &res) != nil || res.Decision != "DENY" || res.Reason != "JavaScript execution is disabled" || res.Permissions["select"].Access.Policy.ID != 57 {
		t.Fatalf("expected a script policy denial, got HTTP %d %s", rec.Code, rec.Body.String())
	}
	// Observe the publication directly now that the policy cannot read
	// external attributes through a JavaScript condition.
	view := store.View()
	sources, err := view.UserStoreSources(nil)
	if err != nil || len(sources) != 1 {
		t.Fatalf("user store sources %v, %v", sources, err)
	}
	document := view.MultiUserDocument(sources[0].Key)
	if sources[0].Key == "" {
		var cached policystore.Documents
		view.RestoreAdminUserStore(&cached)
		document = cached.UserStore
	}
	var users model.RangerUserStore
	if len(document) > 0 {
		if err := json.Unmarshal(document, &users); err != nil {
			t.Fatal(err)
		}
	}
	if got := users.UserAttrMapping["alice"]["clearance"]; (got == "approved") != approved {
		t.Fatalf("unexpected alice clearance %q (approved=%t)", got, approved)
	}
}

func TestMultiSourceUserStoreThroughPDP(t *testing.T) {
	var phase, adminUsers atomic.Int32
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" && r.Method == http.MethodPost {
			fmt.Fprint(w, `{"access_token":"fixture"}`)
			return
		}
		if r.URL.Path != "/attributes" || r.Header.Get("Authorization") != "Bearer fixture" {
			http.Error(w, "missing attribute service token", 401)
			return
		}
		switch phase.Load() {
		case 1, 2:
			http.Error(w, "maintenance", http.StatusServiceUnavailable)
		case 3:
			fmt.Fprint(w, `{"body":{"alice":{"clearance":["revoked"]}}}`)
		default:
			fmt.Fprint(w, `{"body":{"alice":{"clearance":["approved"]}}}`)
		}
	}))
	defer external.Close()
	root := t.TempDir()
	config := filepath.Join(root, "oauth.cfg")
	data := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`{"tokenUrl":"%s/token","params":[],"headers":[]}`, external.URL)))
	if err := os.WriteFile(config, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	source := fmt.Sprintf(`{"name":"attributes","enricher":"org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher","enricherOptions":{"userStoreRetrieverClassName":"org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever","retriever_1_api":"attrName=clearance,userStoreURL=%s/attributes,configFile=%s"}}`, external.URL, config)
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/policies/download/"):
			switch phase.Load() {
			case 0:
				w.Write(userSourcePolicy(1, source))
			case 4:
				w.Write(userSourcePolicy(2, ""))
			default:
				w.WriteHeader(304)
			}
		case strings.Contains(r.URL.Path, "/xusers/"):
			adminUsers.Add(1)
			if phase.Load() != 4 || r.URL.Query().Get("lastKnownUserStoreVersion") != "-1" {
				t.Errorf("unexpected Admin user store request %s at phase %d", r.URL, phase.Load())
			}
			fmt.Fprint(w, `{"userStoreVersion":2,"userAttrMapping":{"alice":{"clearance":"approved"}}}`)
		default:
			w.WriteHeader(304)
		}
	}))
	defer admin.Close()
	client, err := adminclient.New(adminclient.Config{BaseURL: admin.URL, ServiceName: "gp"})
	if err != nil {
		t.Fatal(err)
	}
	opts := policystore.Options{EnableImplicitUserStoreEnricher: true, UserStoreFromAdmin: true, CacheFile: filepath.Join(root, "snapshot.json")}
	store, _ := policystore.NewWithOptions("gp", opts)
	ref := New(client, store)
	refresh := func(fails bool) {
		t.Helper()
		if err := ref.Refresh(t.Context()); (err != nil) != fails {
			t.Fatalf("phase %d: %v", phase.Load(), err)
		}
	}
	refresh(false)
	assertUserAccess(t, store, true)
	phase.Store(1)
	refresh(true)
	assertUserAccess(t, store, true)
	phase.Store(2)
	store, _ = policystore.NewWithOptions("gp", opts)
	if err := store.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	ref = New(client, store)
	refresh(true)
	assertUserAccess(t, store, true)
	phase.Store(3)
	refresh(false)
	assertUserAccess(t, store, false)
	phase.Store(4)
	refresh(false)
	assertUserAccess(t, store, true)
	if adminUsers.Load() != 1 || store.Versions().UserStore != 2 {
		t.Fatalf("Admin user-store calls %d, versions %+v", adminUsers.Load(), store.Versions())
	}
}

func TestLocalPoliciesPollFileUserSource(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "members.properties")
	source := fmt.Sprintf(`{"enricher":"org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher","enricherOptions":{"userStoreRetrieverClassName":"org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever","retriever_1_api":"attrName=clearance,dataFile=%s"}}`, path)
	policies := filepath.Join(root, "policies.json")
	if err := os.WriteFile(policies, userSourcePolicy(1, source), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("alice=approved\n"), 0600); err != nil {
		t.Fatal(err)
	}
	store, _ := policystore.New("gp")
	ref := NewLocal(store, root)
	if diag, err := ref.LoadFiles(t.Context(), policies, "", "", ""); err != nil || diag != nil {
		t.Fatalf("load: %v, %v", diag, err)
	}
	assertUserAccess(t, store, true)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := ref.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertUserAccess(t, store, false)
}
