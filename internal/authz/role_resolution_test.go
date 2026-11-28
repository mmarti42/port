package authz

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/resourceacl"
)

type roleACLCase struct {
	Resource             string
	Policy, Version      int64
	Access, Mask, Filter int
	Empty                bool
}

func (c roleACLCase) principals(resolved bool, n int) (users, groups, roles []string) {
	if !resolved {
		roles = []string{"absent"}
		if !c.Empty {
			roles = append(roles, "outer")
		}
	} else if n != 0 {
		v := strconv.Itoa(n)
		users, groups = []string{"direct" + v, "user" + v}, []string{"dept" + v, "team" + v}
	}
	return
}

func roleFixture(t *testing.T, filename string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../testdata/greenplum/" + filename)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestResourcePermissionsRoleResolution(t *testing.T) {
	var suite struct {
		UnmatchedDecisions map[string]string
		Roles              json.RawMessage
		Stages             []struct {
			Roles, Version int
			Policies       string
			Checks         []roleACLCase
		}
	}
	if err := json.Unmarshal(roleFixture(t, "acl/role-resolution-checks.json"), &suite); err != nil {
		t.Fatal(err)
	}
	for _, resolve := range []bool{false, true} {
		t.Run(fmt.Sprintf("resolve=%t", resolve), func(t *testing.T) {
			s, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{ResolveACLRoles: resolve})
			if err != nil {
				t.Fatal(err)
			}
			var current int
			var held policystore.View
			for idx, stage := range suite.Stages {
				doc := policystore.Documents{}
				if stage.Roles != 0 {
					current = stage.Roles
					var roles map[string]any
					if err := json.Unmarshal(bytes.ReplaceAll(suite.Roles, []byte("#"), []byte(strconv.Itoa(current))), &roles); err != nil {
						t.Fatal(err)
					}
					roles["roleVersion"] = current
					doc.Roles, err = json.Marshal(roles)
					if err != nil {
						t.Fatal(err)
					}
				}
				switch stage.Policies {
				case "full":
					doc.Policies = roleFixture(t, "acl/role-resolution-policies.json")
					doc.Tags = roleFixture(t, "evaluator-state/tags.json")
				case "delta":
					doc.Policies = roleFixture(t, "acl/role-resolution-delta.json")
				}
				if stage.Version != 0 {
					var header map[string]json.RawMessage
					if err := json.Unmarshal(doc.Policies, &header); err != nil {
						t.Fatal(err)
					}
					header["policyVersion"] = json.RawMessage(strconv.Itoa(stage.Version))
					doc.Policies, err = json.Marshal(header)
					if err != nil {
						t.Fatal(err)
					}
				}
				if err := s.InstallUpdate(s.View(), doc); err != nil {
					t.Fatal(err)
				}
				if idx == 0 {
					held = s.View()
					// An access decision for "late" must not prewarm its ACL.
					if got, err := authorizeRoleMember(held, "late", 1); err != nil || got.Decision != "ALLOW" {
						t.Fatalf("authorize before first ACL: %+v, %v", got, err)
					}
				}
				for _, check := range stage.Checks {
					t.Run(fmt.Sprintf("stage=%d/%s", idx, check.Resource), func(t *testing.T) {
						check.verify(t, s.View(), resolve, current, suite.UnmatchedDecisions[check.Resource])
					})
				}
				if idx > 0 {
					// Views already handed to callers keep their policy/role
					// generation; a new full policy load gets new summaries.
					suite.Stages[0].Checks[0].verify(t, held, resolve, 1, "DENY")
				}
			}
		})
	}
}

func authorizeRoleMember(v policystore.View, database string, member int) (Result, error) {
	ctx := &Context{ServiceName: "gpdb_dev", AccessTime: 1738368000000}
	resource := &Resource{Name: "database:" + database}
	input := Request{User: &User{Name: "user" + strconv.Itoa(member)}, Context: ctx, Access: &Access{Resource: resource, Permissions: []string{"select"}}}
	return Authorize(v, ctx.ServiceName, input)
}

func (c roleACLCase) verify(t *testing.T, v policystore.View, expand bool, current int, unmatched string) {
	t.Helper()
	ctx := &Context{ServiceName: "gpdb_dev", AccessTime: 1738368000000}
	resource := &Resource{Name: "database:" + c.Resource}
	perms, err := GetResourcePermissions(v, ctx.ServiceName, ResourcePermissionsRequest{Resource: resource, Context: ctx})
	if err != nil {
		t.Fatal(err)
	}
	users, groups, roles := c.principals(expand, c.Access)
	for _, pair := range []struct {
		got  PrincipalPermissions
		want []string
	}{{perms.Users, users}, {perms.Groups, groups}, {perms.Roles, roles}} {
		if !slices.Equal(slices.Sorted(maps.Keys(pair.got)), pair.want) {
			t.Errorf("permissions: got %v, want %v", pair.got, pair.want)
		}
		for _, rights := range pair.got {
			r := rights["select"].Access
			if len(rights) != 1 || r.Decision != "ALLOW" || r.Policy.ID != c.Policy || r.Policy.Version == nil || *r.Policy.Version != c.Version {
				t.Errorf("permissions: %+v", rights)
			}
		}
	}
	res, err := v.Resource(resource.Name)
	if err != nil {
		t.Fatal(err)
	}
	acl, err := v.GetResourceACLs(model.AccessRequest{Resource: res})
	if err != nil {
		t.Fatal(err)
	}
	checkTransform := func(list []resourceacl.Transform, version int, mask bool) {
		t.Helper()
		if version == 0 {
			if len(list) != 0 {
				t.Errorf("unexpected transform %+v", list)
			}
			return
		}
		if len(list) != 1 {
			t.Fatalf("expected one transform, got %+v", list)
		}
		item := list[0]
		u, g, r := c.principals(expand, version)
		if !slices.Equal(item.Users, u) || !slices.Equal(item.Groups, g) || !slices.Equal(item.Roles, r) {
			t.Errorf("transform principals %+v, want %v %v %v", item, u, g, r)
		}
		if mask && (item.MaskInfo == nil || item.MaskInfo.DataMaskType == nil || *item.MaskInfo.DataMaskType != "MASK_CUSTOM") {
			t.Errorf("mask %+v", item)
		}
		if !mask && (item.FilterInfo == nil || item.FilterInfo.FilterExpr == nil || *item.FilterInfo.FilterExpr != "active") {
			t.Errorf("filter %+v", item)
		}
	}
	checkTransform(acl.DataMasks, c.Mask, true)
	checkTransform(acl.RowFilters, c.Filter, false)
	if unmatched == "" {
		unmatched = "DENY"
	}
	for candidate := 1; candidate <= 3; candidate++ {
		result, err := authorizeRoleMember(v, c.Resource, candidate)
		if err != nil {
			t.Fatal(err)
		}
		allow := !c.Empty && candidate == current
		want := unmatched
		if allow {
			want = "ALLOW"
		}
		right := result.Permissions["select"]
		if result.Decision != want || (right.DataMask != nil) != (allow && c.Mask != 0) || (right.RowFilter != nil) != (allow && c.Filter != 0) {
			t.Errorf("authorize user%d: %+v, want %s", candidate, result, want)
		}
	}
}
