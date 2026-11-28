package policystore

import (
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestTrustedSuperUsersAndRevocation(t *testing.T) {
	s, _ := NewWithOptions("gp", Options{SuperUsers: []string{"plugin-user"}, UseRangerGroups: true})
	const before = `{"serviceName":"gp","policyVersion":1,"serviceConfig":{"ranger.plugin.super.groups":"operators"},"serviceDef":{"name":"greenplum","resources":[{"name":"database"}],"accessTypes":[{"name":"select"}]},"policies":[{"id":45,"isAuditEnabled":true,"resources":{"database":{"values":["a"]}},"denyPolicyItems":[{"groups":["public"],"accesses":[{"type":"select"}]}]}]}`
	if err := s.InstallDocuments(Documents{Policies: []byte(before), UserStore: []byte(`{"userStoreVersion":5,"userGroupMapping":{"from-service":["operators"]}}`)}); err != nil {
		t.Fatal(err)
	}
	req := model.AccessRequest{User: "from-service", Resource: model.AccessResource{Elements: map[string]string{"database": "a"}}, AccessType: "select"}
	old := s.View()
	check := func(v View, req model.AccessRequest, allow bool, id int64) {
		t.Helper()
		got, err := v.Evaluate(req)
		if err != nil || !got.IsAccessDetermined || got.IsAllowed != allow || got.PolicyID != id || !got.IsAudited {
			t.Fatal(got, err)
		}
	}
	check(old, req, true, -1)
	req.User = "plugin-user"
	check(old, req, true, -1)
	req.User = "ordinary"
	req.SuperUser = true
	check(old, req, false, 45)
	req.AccessType = model.SuperUserAccess
	check(old, req, false, -1)
	if err := s.InstallDocuments(Documents{UserStore: []byte(`{"userStoreVersion":6,"userGroupMapping":{}}`)}); err != nil {
		t.Fatal(err)
	}
	req.User = "from-service"
	check(old, req, true, -1)
	check(s.View(), req, false, -1)
}
