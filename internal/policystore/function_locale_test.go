package policystore_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestFunctionMessageLocaleAfterRestart(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/requestscripts/function-locale-messages/policies.json")
	if err != nil {
		t.Fatal(err)
	}
	var snapshot map[string]any
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	// Locale belongs to the running PDP. Neither the Admin service definition
	// nor request attributes select the translation.
	snapshot["serviceDef"].(map[string]any)["rhinoLocale"] = "zh-CN"
	for _, rawPolicy := range snapshot["policies"].([]any) {
		p := rawPolicy.(map[string]any)
		if p["name"] == "return-close-en" {
			c := p["policyItems"].([]any)[0].(map[string]any)["conditions"].([]any)[0].(map[string]any)
			c["values"] = []string{"try{Function('return ; )');false}catch(e){e.message==='syntax error'};if(false){eval('true')};true"}
		}
	}
	raw, err = json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(t.TempDir(), "cache.json")
	check := func(store *policystore.Store) {
		t.Helper()
		req := authz.Request{User: &authz.User{Name: "alice", Groups: []string{"staff"}}, Access: &authz.Access{Resource: &authz.Resource{Name: "database:return-semicolon-close-en"}, Permissions: []string{"select"}}, Context: &authz.Context{ServiceName: "gpdb_dev", AdditionalInfo: map[string]any{"rhinoLocale": "fr-FR"}}}
		result, err := authz.Authorize(store.View(), "gpdb_dev", req)
		expectProductEvalDenial(t, result, err, 95203, 1)
		req.Access.Resource.Name = "database:return-close-en"
		result, err = authz.Authorize(store.View(), "gpdb_dev", req)
		expectProductEvalDenial(t, result, err, 95200, 1)
	}
	for i, locale := range []string{"en-US", "fr-FR", "zh-CN", ""} {
		s, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{CacheFile: cache, RhinoLocale: locale})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			err = s.Install(raw, nil)
		} else {
			err = s.RestoreCache()
		}
		if err != nil {
			t.Fatal(err)
		}
		check(s)
	}
}
