package resourceacl

import (
	"fmt"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestConcurrentRoleSummaryInitialization(t *testing.T) {
	repo, _ := permissionFixture(t, "acl/greenplum_permissions.json")
	req := model.AccessRequest{Resource: model.AccessResource{Elements: map[string]string{"database": "lab", "schema": "acl", "table": "basic"}}}
	const callers = 24
	start, results := make(chan struct{}), make(chan string, callers)
	for i := 0; i < callers; i++ {
		name := fmt.Sprintf("member%d", i)
		roles := model.NewRoleIndex(&model.RangerRoles{RangerRoles: []model.Role{{Name: "analyst", Users: []model.RoleMember{{Name: name}}, Groups: []model.RoleMember{{Name: name}}}}})
		go func() {
			<-start
			res, err := repo.GetResourceACLsWithRoles(req, false, false, roles)
			if err != nil {
				results <- "error"
				return
			}
			for member := range res.Users {
				if member != "reader" && res.Groups[member]["select"].Result == Allowed {
					results <- member
					return
				}
			}
			results <- "error"
		}()
	}
	close(start)
	first := <-results
	if first == "error" {
		t.Fatal("no consistent user/group ACL")
	}
	for i := 1; i < callers; i++ {
		if got := <-results; got != first {
			t.Errorf("first role membership changed from %s to %s", first, got)
		}
	}
}
