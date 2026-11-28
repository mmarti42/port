package pdprest

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestPDPAuthorization(t *testing.T) {
	store, _ := policystore.New("gpdb_dev")
	caller, err := HeaderCaller("X-Remote-User", []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(store, "gpdb_dev", caller, map[string][]string{"gpdb_dev": {"sql-worker"}, "*": {"global-worker"}})
	if err != nil {
		t.Fatal(err)
	}
	const ctx = `"context":{"serviceName":"gpdb_dev","accessTime":1750000000000}`
	const access = `{"resource":{"name":"table:analytics/public/orders"},"permissions":["select","insert"]}`
	const single = `{"requestId":"test","user":{"name":"alice"},"access":` + access + `,` + ctx + `}`
	const acl = `{"resource":{"name":"table:analytics/public/orders"},` + ctx + `}`
	post := func(path, body, caller, peer string, want int) []byte {
		t.Helper()
		r := httptest.NewRequest("POST", "/authz/v1/"+path, strings.NewReader(body))
		r.RemoteAddr = peer
		r.Header.Set("X-Remote-User", caller)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Forwarded-For", "127.0.0.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: got %d %s, want %d", path, w.Code, w.Body.String(), want)
		}
		if !json.Valid(w.Body.Bytes()) {
			t.Fatalf("invalid JSON: %s", w.Body.String())
		}
		return w.Body.Bytes()
	}
	local := "127.0.0.1:35000"
	post("authorize", single, "", local, 401)
	post("authorize", single, "alice", "192.0.2.1:35000", 401)
	post("authorize", single, "bob", local, 403)
	post("authorize", single, "alice", local, 503)
	if err := store.LoadFiles("../../testdata/greenplum/greenplum_access.json", "", "", ""); err != nil {
		t.Fatal(err)
	}
	var out authz.Result
	if err := json.Unmarshal(post("authorize", single, "alice", local, 200), &out); err != nil {
		t.Fatal(err)
	}
	selectResult := out.Permissions["select"]
	if out.RequestID != "test" || out.Decision != "DENY" || selectResult.Access.Decision != "ALLOW" || selectResult.Access.Policy.ID != 101 || selectResult.Access.Policy.Version == nil || *selectResult.Access.Policy.Version != 7 || out.Permissions["insert"].Access.Decision != "DENY" {
		t.Fatalf("%+v", out)
	}
	for _, addition := range []string{`"roles":["sql-admin"]`, `"groups":["analysts"]`, `"attributes":{"unit":"sales"}`} {
		body := strings.Replace(single, `"name":"alice"`, `"name":"alice",`+addition, 1)
		post("authorize", body, "alice", local, 403)
		post("authorize", body, "sql-worker", local, 200)
	}
	owner := strings.Replace(access, `"name":"table:analytics/public/orders"`, `"name":"table:analytics/public/orders","attributes":{"OWNER":"alice"}`, 1)
	multi := `{"user":{"name":"alice"},"accesses":[` + strings.Replace(access, `,"insert"`, "", 1) + `,` + owner + `],` + ctx + `}`
	post("authorizeMulti", multi, "alice", local, 403)
	post("authorizeMulti", multi, "sql-worker", local, 200)
	var m authz.MultiResult
	if err := json.Unmarshal(post("authorizeMulti", multi, "global-worker", local, 200), &m); err != nil || m.Decision != "PARTIAL" || len(m.Accesses) != 2 {
		t.Fatal(m, err)
	}
	post("permissions", acl, "alice", local, 403)
	post("permissions", acl, "sql-worker", local, 200)
	post("permissions", acl, "global-worker", local, 200)
	h, err = New(store, "gpdb_dev", caller, map[string][]string{"gpdb_dev": {"", " \t", "\u2003"}, "*": {" global-worker "}})
	if err != nil {
		t.Fatal(err)
	}
	post("permissions", acl, "global-worker", local, 200)
	post("permissions", acl, "sql-worker", local, 403)
	post("authorize", single+single, "alice", local, 200)
	post("authorize", strings.Replace(single, "table:analytics/public/orders", "bogus:orders", 1), "alice", local, 400)
}
