package policystore_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

// RoleBootstrapOracle checks the same inputs and public replies using the
// release EmbeddedResourcePolicySource and RangerEmbeddedAuthorizer.
func TestEmbeddedRoleBootstrap(t *testing.T) {
	const service = "gpdb_dev"
	const role = `"rangerRoles":[{"name":"employee","users":[{"name":"alice"}]}]`
	policies, err := os.ReadFile("../../testdata/greenplum/acl/bootstrap-policies.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []struct {
		name, document string
		assigned       bool
		version        int64
	}{
		{"missing", "", false, -1},
		{"null", "null", false, -1},
		{"object", "{}", false, -1},
		{"empty", `{"serviceName":"gpdb_dev","roleVersion":1,"rangerRoles":[]}`, false, 1},
		{"assigned", `{"serviceName":"gpdb_dev","roleVersion":1,` + role + `}`, true, 1},
		{"nameless", `{"roleVersion":1,` + role + `}`, true, 1},
	} {
		for _, expand := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/expand=%v", source.name, expand), func(t *testing.T) {
				options := policystore.Options{ResolveACLRoles: expand, CacheFile: filepath.Join(t.TempDir(), "cache.json")}
				store, err := policystore.NewWithOptions(service, options)
				if err != nil {
					t.Fatal(err)
				}
				var packet []byte
				if source.document != "" {
					packet = []byte(source.document)
				}
				if err := store.Install(policies, packet); err != nil {
					t.Fatal(err)
				}
				verify := func(store *policystore.Store) {
					t.Helper()
					view := store.View()
					if view.Versions().Roles != source.version {
						t.Fatalf("roles version %d", view.Versions().Roles)
					}
					res := &authz.Resource{Name: "database:member"}
					acl, err := authz.GetResourcePermissions(view, service, authz.ResourcePermissionsRequest{Resource: res, Context: &authz.Context{ServiceName: service}})
					if err != nil {
						t.Fatal(err)
					}
					if (len(acl.Users) > 0) != (expand && source.assigned) || (len(acl.Roles) > 0) == expand || len(acl.Groups) > 0 {
						t.Fatalf("unexpected ACL %+v", acl)
					}
					if !expand || source.assigned {
						entry := acl.Roles["employee"]["select"]
						if expand {
							entry = acl.Users["alice"]["select"]
						}
						p := entry.Access.Policy
						if entry.Access.Decision != "ALLOW" || p.ID != 7601 || p.Version == nil || *p.Version != 2 {
							t.Fatalf("unexpected ACL entry %+v", entry)
						}
					}
					for _, user := range []string{"alice", "bob"} {
						member := source.assigned && user == "alice"
						for _, q := range []struct {
							db      string
							matched bool
							id      int64
						}{
							{"member", member, 7601}, {"direct", user == "alice", 7602}, {"script", member, 7603}, {"outside", !member, 7604},
							{"any", member, 7605}, {"macro", member, 7606}, {"names", true, 7607},
						} {
							req := authz.Request{User: &authz.User{Name: user}, Access: &authz.Access{Resource: &authz.Resource{Name: "database:" + q.db}, Permissions: []string{"select"}}, Context: &authz.Context{ServiceName: service}}
							got, err := authz.Authorize(view, service, req)
							if err != nil {
								t.Fatal(err)
							}
							if q.id >= 7603 {
								expectProductEvalDenial(t, got, err, q.id, q.id-7599)
								continue
							}
							decision, id := "DENY", int64(-1)
							if q.matched {
								decision, id = "ALLOW", q.id
							}
							detail := got.Permissions["select"].Access
							if got.Decision != decision || detail.Decision != decision || detail.Policy.ID != id || (detail.Policy.Version != nil) != q.matched || q.matched && *detail.Policy.Version != id-7599 {
								t.Fatalf("%s/%s: %+v", user, q.db, got)
							}
						}
					}
				}
				verify(store)
				if err := store.InstallDocuments(policystore.Documents{Roles: []byte(" null ")}); err != nil {
					t.Fatal(err)
				}
				cold, err := policystore.NewWithOptions(service, options)
				if err != nil {
					t.Fatal(err)
				}
				if err = cold.RestoreCache(); err != nil {
					t.Fatal(err)
				}
				verify(cold)
			})
		}
	}
}
