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

func TestAuthorizeReturnsDisabledEvalAsPolicyDenial(t *testing.T) {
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
	const wantReason = "JavaScript eval is disabled"
	const common = `"user":{"name":"reader"},"context":{"serviceName":"gpdb_dev"}`
	const matched = `{"resource":{"name":"database:eval_true"},"permissions":["select"]}`
	const other = `{"resource":{"name":"database:unrelated"},"permissions":["select"]}`
	var single authz.Result
	post("authorize", "{"+common+`,"access":`+matched+"}", &single)
	right := single.Permissions["select"].Access
	if single.Decision != "DENY" || single.Reason != wantReason || right.Decision != "DENY" ||
		right.Reason != wantReason || right.Policy.ID != 4100 || right.Policy.Version == nil || *right.Policy.Version != 7 {
		t.Fatalf("single response: %+v", single)
	}
	var event audit.Event
	if err := json.Unmarshal(events.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Result != 0 || event.Reason == nil || *event.Reason != wantReason || event.Policy != 4100 {
		t.Fatalf("audit event: %+v", event)
	}
	var multi authz.MultiResult
	post("authorizeMulti", "{"+common+`,"accesses":[`+other+","+matched+"]}", &multi)
	if multi.Decision != "DENY" || multi.Reason != wantReason || len(multi.Accesses) != 2 {
		t.Fatalf("multi response: %+v", multi)
	}
	outside, inside := multi.Accesses[0], multi.Accesses[1]
	if outside.Reason != "" || outside.Permissions["select"].Access.Policy.ID != -1 ||
		inside.Reason != wantReason || inside.Permissions["select"].Access.Reason != wantReason {
		t.Fatalf("multi results: %+v", multi.Accesses)
	}
	var perms authz.ResourcePermissions
	post("permissions", `{"resource":{"name":"database:eval_true"},"context":{"serviceName":"gpdb_dev"}}`, &perms)
	acl := perms.Users["reader"]["select"].Access
	if acl.Decision != "DENY" || acl.Reason != wantReason || acl.Policy.ID != 4100 || acl.Policy.Version == nil || *acl.Policy.Version != 7 {
		t.Fatalf("permissions response: %+v", perms)
	}
}
