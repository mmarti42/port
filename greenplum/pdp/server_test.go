package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

const basePolicy = `{"serviceName":"gpdb_dev","policyVersion":1,"serviceDef":{"name":"greenplum","resources":[{"name":"database"},{"name":"schema","parent":"database"},{"name":"table","parent":"schema"}],"accessTypes":[{"name":"select"}]},"policies":[{"id":101,"version":1,"resources":{"database":{"values":["analytics"]},"schema":{"values":["public"]},"table":{"values":["orders"]}},"policyItems":[{"users":["alice"],"accesses":[{"type":"select","isAllowed":true}]}]}]}`

func newTestServer(t *testing.T, policy string) (*Server, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policies.json")
	if err := os.WriteFile(path, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{Service: "gpdb_dev", Policies: path})
	if err != nil {
		t.Fatal(err)
	}
	return server, path
}

func check(user string) Check {
	return Check{AccessRequest: model.AccessRequest{User: user, AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "analytics", "schema": "public", "table": "orders"}}}}
}
func request(statement int64, checks ...Check) Request {
	return Request{Version: 1, BackendPID: os.Getpid(), StatementID: statement, Checks: checks}
}

func TestPinEntireSQLAcrossReloadAndErrors(t *testing.T) {
	server, path := newTestServer(t, basePolicy)
	first := request(1, check("alice"))
	if got := server.Evaluate(first); got.Decision != decisionAllow {
		t.Fatalf("initial=%+v", got)
	}
	var revoked map[string]any
	if err := json.Unmarshal([]byte(basePolicy), &revoked); err != nil {
		t.Fatal(err)
	}
	revoked["policyVersion"] = 2
	revoked["policies"].([]any)[0].(map[string]any)["policyItems"] = []any{}
	raw, _ := json.Marshal(revoked)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := server.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := server.Evaluate(first); got.Decision != decisionAllow {
		t.Fatalf("same statement lost pinned generation: %+v", got)
	}
	if got := server.Evaluate(request(2, check("alice"))); got.Decision != decisionDeny {
		t.Fatalf("revocation ignored: %+v", got)
	}
	if err := os.WriteFile(path, []byte("invalid snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := server.Reload(); err == nil {
		t.Fatal("bad update accepted")
	}
	if got := server.Evaluate(request(3, check("alice"))); got.Decision != decisionError {
		t.Fatalf("bad snapshot permitted new statement: %+v", got)
	}
	if got := server.Evaluate(request(2, check("alice"))); got.Decision != decisionDeny {
		t.Fatalf("bad update changed the current pinned SQL: %+v", got)
	}
}

func TestBatchIsFailClosed(t *testing.T) {
	server, _ := newTestServer(t, basePolicy)
	if got := server.Evaluate(request(1, check("alice"), check("bob"))); got.Decision != decisionDeny {
		t.Fatalf("partial batch permit: %+v", got)
	}
	if got := server.Evaluate(request(2)); got.Decision != decisionError {
		t.Fatalf("empty batch accepted: %+v", got)
	}
}

func TestActualColumnsRequireObligations(t *testing.T) {
	var document map[string]any
	json.Unmarshal([]byte(basePolicy), &document)
	def := document["serviceDef"].(map[string]any)
	resources := append(def["resources"].([]any), map[string]any{"name": "column", "parent": "table"})
	def["resources"] = resources
	def["dataMaskDef"] = map[string]any{"resources": resources}
	document["policies"].([]any)[0].(map[string]any)["resources"].(map[string]any)["column"] = map[string]any{"values": []string{"*"}}
	mask := map[string]any{}
	json.Unmarshal([]byte(`{"id":301,"version":1,"policyType":1,"resources":{"database":{"values":["analytics"]},"schema":{"values":["public"]},"table":{"values":["orders"]},"column":{"values":["customer"]}},"dataMaskPolicyItems":[{"users":["alice"],"accesses":[{"type":"select","isAllowed":true}],"dataMaskInfo":{"dataMaskType":"CUSTOM","valueExpr":"redacted"}}]}`), &mask)
	document["policies"] = append(document["policies"].([]any), mask)
	raw, _ := json.Marshal(document)
	server, _ := newTestServer(t, string(raw))
	for index, test := range []struct {
		columns []string
		want    uint32
	}{{[]string{"id"}, decisionAllow}, {[]string{"customer"}, decisionObligation}, {[]string{"id", "customer"}, decisionObligation}} {
		value := check("alice")
		value.Columns = test.columns
		encoded, _ := json.Marshal(request(int64(index+1), value))
		var fromWire Request
		if err := json.Unmarshal(encoded, &fromWire); err != nil {
			t.Fatal(err)
		}
		if got := server.Evaluate(fromWire); got.Decision != test.want {
			t.Fatalf("columns=%v result=%+v", test.columns, got)
		}
	}
}

func TestNativeRequest(t *testing.T) {
	server, _ := newTestServer(t, basePolicy)
	pid := int32(os.Getpid())
	for _, tc := range []struct {
		user     string
		decision uint32
	}{{"alice", decisionAllow}, {"bob", decisionDeny}} {
		raw, err := json.Marshal(request(1, check(tc.user)))
		if err != nil {
			t.Fatal(err)
		}
		result, err := server.evaluateJSON(raw, pid)
		if err != nil || result.Decision != tc.decision || result.Text != "" {
			t.Fatalf("%s result=%+v err=%v", tc.user, result, err)
		}
		for name, payload := range map[string][]byte{"empty": nil, "truncated": raw[:len(raw)-4], "second document": append(append([]byte(nil), raw...), raw...), "oversized": make([]byte, maxRequest+1), "unknown field": []byte(`{"version":1,"allow":true}`)} {
			if result, err := server.evaluateJSON(payload, pid); err == nil || result.Decision == decisionAllow {
				t.Fatalf("%s was accepted: %+v %v", name, result, err)
			}
		}
		if result, err := server.evaluateJSON(raw, pid+1); err == nil || result.Decision == decisionAllow {
			t.Fatalf("mismatched PID was accepted: %+v %v", result, err)
		}
	}
}

func TestSiblingResourceAndScriptDenialThroughNativeRequest(t *testing.T) {
	policy := strings.Replace(basePolicy, `"accessTypes":`, `"policyConditions":[{"name":"script","evaluator":"org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}],"accessTypes":`, 1)
	policy = strings.Replace(policy, `"table","parent":"schema"}]`, `"table","parent":"schema"},{"name":"sequence","parent":"schema"}]`, 1)
	policy = strings.Replace(policy, `"users":["alice"]`, `"conditions":[{"type":"script","values":["true"]}],"users":["alice"]`, 1)
	server, _ := newTestServer(t, policy)
	raw, err := json.Marshal(request(1, check("alice")))
	if err != nil {
		t.Fatal(err)
	}
	out, err := server.evaluateJSON(raw, int32(os.Getpid()))
	if err != nil || out.Decision != decisionDeny || out.Text != model.ErrJavaScriptDisabled.Error() || out.PolicyID != 101 || out.PolicyVersion != 1 {
		t.Fatalf("result=%+v err=%v", out, err)
	}
}

func TestABIGuardPoisonsWorkerAfterPanic(t *testing.T) {
	for name, fault := range map[string]func(){
		"panic":                func() { panic("test") },
		"runtime bounds panic": func() { var empty []string; _ = empty[0] },
	} {
		t.Run(name, func(t *testing.T) {
			server, _ := newTestServer(t, basePolicy)
			b := bridge{server: server}
			var diagnosis error
			record := func(err error) { diagnosis = err }
			if rc := b.call(func() error { fault(); return nil }, record); rc != -2 || diagnosis != errPanic || b.server != nil {
				t.Fatalf("rc=%d diagnosis=%v server=%p", rc, diagnosis, b.server)
			}
			if rc := b.call(func() error { t.Fatal("invoked poisoned PDP"); return nil }, record); rc != -2 {
				t.Fatalf("poisoned rc=%d", rc)
			}
		})
	}
}

func TestPreparedPlanComparesActualRowObligationForEachSubject(t *testing.T) {
	var document map[string]any
	json.Unmarshal([]byte(basePolicy), &document)
	definition := document["serviceDef"].(map[string]any)
	definition["rowFilterDef"] = map[string]any{"resources": definition["resources"]}
	grant := document["policies"].([]any)[0].(map[string]any)
	grant["policyItems"].([]any)[0].(map[string]any)["users"] = []string{"alice", "view_owner"}
	var filter map[string]any
	json.Unmarshal([]byte(`{"id":401,"version":1,"policyType":2,"resources":{"database":{"values":["analytics"]},"schema":{"values":["public"]},"table":{"values":["orders"]}},"rowFilterPolicyItems":[{"users":["alice"],"accesses":[{"type":"select","isAllowed":true}],"rowFilterInfo":{"filterExpr":"id=1"}}]}`), &filter)
	document["policies"] = append(document["policies"].([]any), filter)
	raw, _ := json.Marshal(document)
	server, _ := newTestServer(t, string(raw))
	for index, test := range []struct{ before, after string }{{"view_owner", "alice"}, {"alice", "view_owner"}} {
		id := uint32(index + 1)
		planning := request(int64(index*3+1), check(test.before))
		planning.Mode = "rowfilter"
		planning.PlanID = id
		if got := server.Evaluate(planning); got.Decision != decisionAllow {
			t.Fatalf("planning=%+v", got)
		}
		commit := request(planning.StatementID)
		commit.Mode = "plan"
		commit.PlanID = id
		commit.RewroteRows = true
		if got := server.Evaluate(commit); got.Decision != decisionAllow {
			t.Fatalf("commit=%+v", got)
		}
		first := request(planning.StatementID, check(test.before))
		first.PlanID = id
		if got := server.Evaluate(first); got.Decision != decisionAllow {
			t.Fatalf("initial execution=%+v", got)
		}
		second := request(planning.StatementID+1, check(test.after))
		second.PlanID = id
		if got := server.Evaluate(second); got.Decision != decisionStale {
			t.Fatalf("role transition %s->%s leaked stale obligation: %+v", test.before, test.after, got)
		}
	}
}
