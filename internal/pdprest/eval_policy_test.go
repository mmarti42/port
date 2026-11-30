package pdprest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/audit"
	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestAuthorizeReturnsDisabledJavaScriptAsPolicyDenial(t *testing.T) {
	var events bytes.Buffer
	store, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{Audit: audit.NewJSONSink(&events)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LoadFiles("../../testdata/greenplum/embedded/eval-policy.json", "", "", ""); err != nil {
		t.Fatal(err)
	}
	handler, err := New(store, "gpdb_dev", func(*http.Request) string { return "reader" },
		map[string][]string{"gpdb_dev": {"reader"}})
	if err != nil {
		t.Fatal(err)
	}
	post := func(path, body string, dst any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/authz/v1/"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned HTTP %d: %s", path, rec.Code, rec.Body.String())
		}
		if err := json.Unmarshal(rec.Body.Bytes(), dst); err != nil {
			t.Fatal(err)
		}
	}
	const wantReason = "JavaScript execution is disabled"
	const common = `"user":{"name":"reader"},"context":{"serviceName":"gpdb_dev"}`
	const matched = `{"resource":{"name":"database:safe"},"permissions":["select"]}`
	const other = `{"resource":{"name":"database:overlap"},"permissions":["insert"]}`
	var single authz.Result
	post("authorize", "{"+common+`,"access":`+matched+"}", &single)
	right := single.Permissions["select"].Access
	if single.Decision != "DENY" || single.Reason != wantReason || right.Decision != "DENY" ||
		right.Reason != wantReason || right.Policy.ID != 4105 || right.Policy.Version == nil || *right.Policy.Version != 7 {
		t.Fatalf("single response: %+v", single)
	}
	var event audit.Event
	if err := json.Unmarshal(events.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Result != 0 || event.Reason == nil || *event.Reason != wantReason || event.Policy != 4105 || event.PolicyVersion == nil || *event.PolicyVersion != 7 {
		t.Fatalf("audit event: %+v", event)
	}
	var multi authz.MultiResult
	post("authorizeMulti", "{"+common+`,"accesses":[`+other+","+matched+"]}", &multi)
	if multi.Decision != "PARTIAL" || multi.Reason != "" || len(multi.Accesses) != 2 {
		t.Fatalf("multi response: %+v", multi)
	}
	outside, inside := multi.Accesses[0], multi.Accesses[1]
	grant, denial := outside.Permissions["insert"].Access, inside.Permissions["select"].Access
	if outside.Decision != "ALLOW" || outside.Reason != "" || grant.Decision != "ALLOW" || grant.Policy.ID != 4108 ||
		inside.Decision != "DENY" || inside.Reason != wantReason || denial.Decision != "DENY" || denial.Reason != wantReason ||
		denial.Policy.ID != right.Policy.ID || denial.Policy.Version == nil || *denial.Policy.Version != *right.Policy.Version {
		t.Fatalf("multi results: %+v", multi.Accesses)
	}
	var allDenied authz.MultiResult
	post("authorizeMulti", "{"+common+`,"accesses":[`+matched+","+matched+"]}", &allDenied)
	if allDenied.Decision != "DENY" || allDenied.Reason != wantReason || len(allDenied.Accesses) != 2 {
		t.Fatalf("all denied: %+v", allDenied)
	}
	var perms authz.ResourcePermissions
	post("permissions", `{"resource":{"name":"database:safe"},"context":{"serviceName":"gpdb_dev"}}`, &perms)
	acl := perms.Users["reader"]["select"].Access
	if acl.Decision != "DENY" || acl.Reason != wantReason || acl.Policy.ID != 4105 || acl.Policy.Version == nil || *acl.Policy.Version != 7 {
		t.Fatalf("permissions response: %+v", perms)
	}
}
