package policystore

import (
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestRequestProcessorServiceConfigAndAtomicUpdate(t *testing.T) {
	policy := strings.Replace(string(rolePolicy(1, "outer")), `"roles":["outer"]`, `"users":["ALICE"]`, 1)
	policy = strings.Replace(policy, `"policies":[`, `"serviceConfig":{"ranger.plugins.conf.ldap.username.caseconversion":"upper","ranger.plugins.conf.mapping.username.handler":"org.apache.ranger.ugsyncutil.transform.RegEx","ranger.plugins.conf.mapping.username.regex":"s/^BOB$/ALICE/","ranger.plugins.conf.mapping.regex.separator":"/"},"policies":[`, 1)
	request := functionRequest()
	request.User = "bob"
	for _, enabled := range []bool{false, true} {
		s, err := NewWithOptions("gpdb_dev", Options{NameTransformation: enabled})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Install([]byte(policy), nil); err != nil {
			t.Fatal(err)
		}
		expectDecision(t, s, request, enabled)
		if enabled {
			bad := strings.Replace(policy, "org.apache.ranger.ugsyncutil.transform.RegEx", "example.CustomMapper", 1)
			if err = s.Install([]byte(bad), nil); err == nil {
				t.Fatal("accepted unsupported mapping")
			}
			expectDecision(t, s, request, true)
		}
	}
}

func TestEmailMembershipChangesUseOneGeneration(t *testing.T) {
	const policy = `{"serviceName":"gp","policyVersion":1,"serviceDef":{"name":"greenplum","resources":[{"name":"database"}],"accessTypes":[{"name":"select"}]},"policies":[{"id":2,"resources":{"database":{"values":["a"]}},"policyItems":[{"groups":["reader"],"accesses":[{"type":"select"}]}]}]}`
	s, err := NewWithOptions("gp", Options{ConvertEmailToUsername: true, UseRangerGroups: true, UseOnlyRangerGroups: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.InstallDocuments(Documents{Policies: []byte(policy), UserStore: []byte(`{"userStoreVersion":1,"userAttrMapping":{"alice":{"_emailAddress":"alice@example.org"}},"userGroupMapping":{"alice":["reader"]}}`)}); err != nil {
		t.Fatal(err)
	}
	request := model.AccessRequest{User: "alice@example.org", UserGroups: []string{"untrusted"}, AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "a"}}, Context: map[string]any{"ISREQUESTPREPROCESSED": true}}
	old := s.View()
	if got, err := old.Evaluate(request); err != nil || !got.IsAllowed {
		t.Fatalf("old %+v %v", got, err)
	}
	if err = s.InstallDocuments(Documents{UserStore: []byte(`{"userStoreVersion":2,"userAttrMapping":{"bob":{"_emailAddress":"alice@example.org"}},"userGroupMapping":{"bob":[]}}`)}); err != nil {
		t.Fatal(err)
	}
	if got, err := old.Evaluate(request); err != nil || !got.IsAllowed {
		t.Fatalf("pinned generation changed %+v %v", got, err)
	}
	if got, err := s.Evaluate(request); err != nil || got.IsAllowed {
		t.Fatalf("new mapping not applied %+v %v", got, err)
	}
}
