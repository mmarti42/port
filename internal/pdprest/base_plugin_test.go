package pdprest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/resourceacl"
)

const basePluginDir = "../../testdata/greenplum/base-plugin"

func TestGreenplumBasePluginHTTP(t *testing.T) {
	checkEmbeddedHTTP(t, basePluginDir, "http.json", 24)
}

// Compare fields available before the embedded API projects ACCESS and ACLs to HTTP.
func TestGreenplumBasePluginStockExpectations(t *testing.T) {
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var suite struct {
		Tests []struct {
			Name    string
			Request model.AccessRequest
			Result  *struct {
				IsAccessDetermined bool `json:"isAccessDetermined,string"`
				IsAllowed          bool
				IsAudited          bool
				PolicyID           int64
			}
			ACLs *struct {
				UserACLs map[string]map[string]struct {
					Result  resourceacl.Decision
					IsFinal bool
					Policy  struct{ ID int64 }
				}
			}
		}
	}
	if err := json.Unmarshal(read("../../testdata/apache/plugin/test_base_plugin_hive.json"), &suite); err != nil {
		t.Fatal(err)
	}
	store, err := policystore.New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	file := func(name string) []byte { return read(filepath.Join(basePluginDir, name)) }
	if err := store.InstallDocuments(policystore.Documents{Policies: file("policies.json"), Tags: file("tags.json"), Roles: file("roles.json"), UserStore: file("users.json")}); err != nil {
		t.Fatal(err)
	}
	view := store.View()
	if got := view.Versions(); got != (policystore.Versions{Policies: 1, Tags: 1, Roles: 1, UserStore: 1}) {
		t.Fatalf("document versions: %+v", got)
	}
	for _, test := range suite.Tests {
		t.Run(test.Name, func(t *testing.T) {
			req := test.Request
			req.Resource.Elements["schema"] = req.Resource.Elements["database"]
			req.Resource.Elements["database"] = "warehouse"
			if want := test.Result; want != nil {
				got, err := view.Evaluate(req)
				if err != nil || got.IsAllowed != want.IsAllowed || got.IsAccessDetermined != want.IsAccessDetermined || got.IsAudited != want.IsAudited || got.PolicyID != want.PolicyID || got.PolicyVersion != nil {
					t.Fatalf("ACCESS: %+v (%v), stock %+v", got, err, want)
				}
				return
			}
			req.AccessType = "_any"
			got, err := view.GetResourceACLs(req)
			if err != nil {
				t.Fatal(err)
			}
			want := test.ACLs.UserACLs
			if len(got.Users) != len(want) || len(got.Groups)+len(got.Roles)+len(got.DataMasks)+len(got.RowFilters) != 0 {
				t.Fatalf("unexpected ACL principals or transformations: %+v", got)
			}
			for user, permissions := range want {
				actual := got.Users[user]
				if len(actual) != len(permissions) {
					t.Fatalf("%s permissions: %+v, stock %+v", user, actual, permissions)
				}
				for right, entry := range permissions {
					got, ok := actual[right]
					if !ok || got.Result != entry.Result || got.IsFinal != entry.IsFinal || got.PolicyID != entry.Policy.ID || got.PolicyVersion != nil {
						t.Errorf("%s/%s: %+v, stock %+v", user, right, got, entry)
					}
				}
			}
		})
	}
}
