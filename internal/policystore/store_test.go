package policystore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestGreenplumServiceSnapshot(t *testing.T) {
	for _, name := range []string{"greenplum_access", "greenplum_programs"} {
		t.Run(name, func(t *testing.T) { testGreenplumSnapshot(t, name) })
	}
}

func testGreenplumSnapshot(t *testing.T, name string) {
	data, err := os.ReadFile("../../testdata/greenplum/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Policies []model.Policy
		Tests    []struct {
			Name    string
			Request model.AccessRequest
			Result  model.AccessResult
		}
	}
	if err := json.Unmarshal(data, &fixture); err != nil || len(fixture.Tests) == 0 {
		t.Fatalf("load fixture: %v", err)
	}
	store, err := New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Install(data, nil); err != nil {
		t.Fatal(err)
	}
	for _, tc := range fixture.Tests {
		t.Run(tc.Name, func(t *testing.T) {
			if name == "greenplum_programs" {
				for _, policy := range fixture.Policies {
					if slices.Contains(policy.Resources["database"].Values, tc.Request.Resource.Elements["database"]) {
						expectPolicyScriptDenied(t, store, tc.Request, policy.ID, policy.Version)
						return
					}
				}
			}
			got, err := store.Evaluate(tc.Request)
			if err != nil || got.IsAllowed != tc.Result.IsAllowed || got.IsAudited != tc.Result.IsAudited {
				t.Fatalf("got %+v, %v; expected allowed=%t audited=%t", got, err, tc.Result.IsAllowed, tc.Result.IsAudited)
			}
		})
	}
}

// This synthetic branch tests a GP6 function signature and a privilege absent
// from the table-only service definition used by the lab.
const policyTemplate = `{"serviceName":"gpdb_dev","policyVersion":%d,
	"serviceDef":{"name":"greenplum","resources":[
		{"name":"database"},{"name":"schema","parent":"database"},
		{"name":"table","parent":"schema"},{"name":"function","parent":"schema"}],
		"accessTypes":[{"name":"execute"},{"name":"select"}]},
	"policies":[{"id":11,"version":%d,"service":"gpdb_dev","serviceType":"greenplum",
		"resources":{"database":{"values":["sample"]},"schema":{"values":["lab"]},
		             "function":{"values":["compute(int4)"]}},
		"policyItems":[{"roles":[%q],"accesses":[{"type":"execute"}]}]}]}`

func rolePolicy(version int, role string) []byte {
	return []byte(fmt.Sprintf(policyTemplate, version, version, role))
}

func roleDoc(version int, role string) []byte {
	return []byte(fmt.Sprintf(`{"serviceName":"gpdb_dev","roleVersion":%d,"rangerRoles":[
		{"name":%q,"roles":[{"name":"leaf"}]},
		{"name":"leaf","groups":[{"name":"lab_group"}]}]}`, version, role))
}

func functionRequest() model.AccessRequest {
	return model.AccessRequest{User: "lab_member", UserGroups: []string{"lab_group"}, AccessType: "execute",
		Resource: model.AccessResource{Elements: map[string]string{"database": "sample", "schema": "lab", "function": "compute(int4)"}}}
}

func expectDecision(t *testing.T, store *Store, req model.AccessRequest, allowed bool) {
	t.Helper()
	got, err := store.Evaluate(req)
	if err != nil || got.IsAllowed != allowed || !got.IsAccessDetermined {
		t.Fatalf("decision %+v, %v; expected allowed=%t", got, err, allowed)
	}
}

func TestRolesRefreshAndInitialState(t *testing.T) {
	if _, err := New("  "); err == nil {
		t.Fatal("accepted empty service name")
	}
	store, _ := New("gpdb_dev")
	req := functionRequest()
	if got, err := store.Evaluate(req); !errors.Is(err, ErrNotReady) || got.IsAllowed {
		t.Fatalf("uninitialized: %+v %v", got, err)
	}
	policies := rolePolicy(1, "outer")
	if err := store.Install(policies, nil); err != nil {
		t.Fatal(err)
	}
	expectDecision(t, store, req, false)
	if store.Versions().Roles != -1 {
		t.Fatal("empty initial membership has no downloaded role version", store.Versions())
	}
	if err := store.Install(policies, roleDoc(1, "outer")); err != nil {
		t.Fatal(err)
	}
	expectDecision(t, store, req, true)
	req.Resource.Elements["function"] = "compute(text)"
	expectDecision(t, store, req, false)
	req = functionRequest()
	req.UserRoles = []string{"outer"}
	if got, err := store.Evaluate(req); err == nil || got.IsAllowed {
		t.Fatalf("accepted request-supplied roles: %+v, %v", got, err)
	}
	req = functionRequest()
	if err := store.Install(rolePolicy(2, "outer"), nil); err != nil {
		t.Fatal(err)
	}
	expectDecision(t, store, req, true)
	if err := store.Install(rolePolicy(2, "outer"), []byte(`{"serviceName":"gpdb_dev","roleVersion":2}`)); err != nil {
		t.Fatal(err)
	}
	expectDecision(t, store, req, false)
}

func TestFailedInstallKeepsPoliciesAndRoles(t *testing.T) {
	store, _ := New("gpdb_dev")
	if err := store.Install(rolePolicy(3, "outer"), roleDoc(3, "outer")); err != nil {
		t.Fatal(err)
	}
	base := string(rolePolicy(4, "new"))
	replace := func(from, to string) string {
		return strings.Replace(base, from, to, 1)
	}
	for _, tc := range []struct {
		name, policies, roles, reason string
	}{
		{"invalid JSON", "{", string(roleDoc(4, "new")), "load ServicePolicies"},
		{"wrong service", replace(`"serviceName":"gpdb_dev"`, `"serviceName":"another"`), string(roleDoc(4, "new")), "serviceName"},
		{"wrong type", replace(`"name":"greenplum"`, `"name":"another"`), string(roleDoc(4, "new")), "service type"},
		{"wrong policy service", replace(`"service":"gpdb_dev"`, `"service":"another"`), string(roleDoc(4, "new")), "policy service"},
		{"wrong tag service type", replace(`"policies":[`, `"tagPolicies":{"serviceName":"tags","serviceDef":{"name":"hive"}},"policies":[`), string(roleDoc(4, "new")), "tagPolicies"},
		{"invalid zone document", replace(`"policies":[`, `"securityZones":{"zone":null},"policies":[`), string(roleDoc(4, "new")), "securityZones"},
		{"malformed audit filter", replace(`"policies":[`, `"serviceConfig":{"ranger.plugin.audit.filters":"[bad]"},"policies":[`), string(roleDoc(4, "new")), "ranger.plugin.audit.filters"},
		{"custom transformer", replace(`"policies":[`, `"serviceConfig":{"ranger.plugins.conf.mapping.groupname.handler":"custom.Mapper"},"policies":[`), string(roleDoc(4, "new")), "serviceConfig"},
		{"malformed audit mode", replace(`"policies":[`, `"auditMode":{},"policies":[`), string(roleDoc(4, "new")), "auditMode"},
		{"policy deltas", replace(`"policies":[`, `"policyDeltas":[],"policies":[`), string(roleDoc(4, "new")), "policyDeltas"},
		{"mask items in access", replace(`"policyItems":[`, `"dataMaskPolicyItems":[{}],"policyItems":[`), string(roleDoc(4, "new")), "data masks"},
		{"invalid policy options", replace(`"policyItems":[`, `"options":["extension"],"policyItems":[`), string(roleDoc(4, "new")), "policy options"},
		{"wrong role service", base, `{"serviceName":"another"}`, "roles serviceName"},
		{"malformed roles", base, "", "RangerRoles"},
		{"stale policies", string(rolePolicy(2, "new")), string(roleDoc(4, "new")), "policy version"},
		{"stale roles", base, string(roleDoc(2, "new")), "role version"},
		{"missing policy version", replace(`"policyVersion":4,`, ""), string(roleDoc(4, "new")), "missing policy version"},
		{"missing role version", base, `{"serviceName":"gpdb_dev","rangerRoles":[]}`, "missing role version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := store.Install([]byte(tc.policies), []byte(tc.roles))
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("Install got %v, wanted error containing %q", err, tc.reason)
			}
			expectDecision(t, store, functionRequest(), true)
		})
	}
	// The failed updates must not advance either component's version.
	if err := store.Install(rolePolicy(4, "new"), roleDoc(4, "new")); err != nil {
		t.Fatal(err)
	}
	expectDecision(t, store, functionRequest(), true)
}

func TestRangerAdminDefaults(t *testing.T) {
	store, _ := New("gpdb_dev")
	policies := strings.Replace(string(rolePolicy(1, "outer")), `"policies":[`, `
		"serviceConfig":{
			"ranger.plugins.conf.mapping.groupname.handler":"org.apache.ranger.ugsyncutil.transform.RegEx",
			"ranger.plugins.conf.ldap.groupname.caseconversion":"none",
			"ranger.plugins.conf.ldap.username.caseconversion":"none",
			"ranger.plugins.conf.mapping.username.handler":"org.apache.ranger.ugsyncutil.transform.RegEx",
			"ranger.plugins.conf.mapping.regex.separator":"/",
			"policy.download.auth.users":"fixture_downloader"
		},
		"policies":[{"id":99,"isEnabled":false,"policyType":1},`, 1)
	policies = strings.Replace(policies, `"name":"greenplum"`, `"name":"greenplum","options":{"enableTagBasedPolicies":"true"}`, 1)
	if err := store.Install([]byte(policies), roleDoc(1, "outer")); err != nil {
		t.Fatal(err)
	}
	expectDecision(t, store, functionRequest(), true)
	req := functionRequest()
	req.UserGroups = []string{"LAB_GROUP"}
	expectDecision(t, store, req, false)
}

func TestReadersSeeOneGeneration(t *testing.T) {
	store, _ := New("gpdb_dev")
	if err := store.Install(rolePolicy(0, "role-0"), roleDoc(0, "role-0")); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			<-start
			req := functionRequest()
			for range 1500 {
				got, err := store.Evaluate(req)
				// Both complete versions permit; a mixed role/policy pair denies.
				if err != nil || !got.IsAllowed || got.PolicyVersion == nil {
					t.Errorf("partial generation: %+v %v", got, err)
					return
				}
			}
		})
	}
	close(start)
	for i := 1; i <= 35; i++ {
		name := fmt.Sprintf("role-%d", i)
		if err := store.Install(rolePolicy(i, name), roleDoc(i, name)); err != nil {
			t.Error(err)
			break
		}
	}
	readers.Wait()
}

func TestExistingReadersObserveRevocation(t *testing.T) {
	store, err := New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Install(rolePolicy(1, "allowed"), roleDoc(1, "allowed")); err != nil {
		t.Fatal(err)
	}

	const workers = 10
	var ready, finished sync.WaitGroup
	ready.Add(workers)
	published := make(chan struct{})
	for id := range workers {
		finished.Go(func() {
			req := functionRequest()
			held := store.View()
			check := func(label string, evaluate func(model.AccessRequest) (model.AccessResult, error), want bool) {
				got, err := evaluate(req)
				if err != nil || !got.IsAccessDetermined || got.IsAllowed != want {
					t.Errorf("reader %d %s: want allowed=%v, got %+v, err=%v", id, label, want, got, err)
				}
			}
			check("before update", held.Evaluate, true)
			ready.Done()
			<-published
			check("store after update", store.Evaluate, false)
			check("fresh view after update", store.View().Evaluate, false)
			check("held view after update", held.Evaluate, true)
		})
	}
	ready.Wait()
	err = store.Install(rolePolicy(2, "restricted"), roleDoc(2, "allowed"))
	close(published)
	finished.Wait()
	if err != nil {
		t.Fatal(err)
	}
}
