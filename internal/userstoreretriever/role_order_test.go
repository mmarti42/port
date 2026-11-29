package userstoreretriever

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestRoleMemberSourceOrder(t *testing.T) {
	f, err := os.Open("../../testdata/greenplum/userstore/role-member-order.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var cases []struct {
		Name                                       string
		Roles                                      model.RangerRoles
		MemberMap                                  []string
		LiveTrue, LiveFalse, CacheTrue, CacheFalse observation
	}
	if err = json.NewDecoder(r).Decode(&cases); err != nil || len(cases) != 100 {
		t.Fatalf("read %d profiles: %v", len(cases), err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			var members []string
			seen := make(map[string]bool)
			for _, m := range tc.Roles.RangerRoles[0].Users {
				if m.Name != "" && !seen[m.Name] {
					seen[m.Name] = true
					members = append(members, m.Name)
				}
			}
			model.JavaRoleMemberMapOrder(members)
			// The single contributor profiles also expose the intermediate
			// membership map, before the role-name filter and both HashMap copies.
			if len(members) != 0 && !slices.Equal(members, tc.MemberMap) {
				t.Fatalf("RangerRolesUtil order: got %v, want %v", members, tc.MemberMap)
			}
			src := "attrName=_emailAddress"
			retriever, err := New(map[string]*string{"retriever_1_role": &src}, Environment{
				DecodedRoleMembers: true,
				GetRolesIfUpdated:  func(context.Context, int64, int64) (*model.RangerRoles, error) { return &tc.Roles, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := retriever.Refresh(context.Background(), 0)
			if err != nil || !raw.RetrievedOrderKnown() {
				t.Fatalf("role delivery: %v, order known: %v", err, raw.RetrievedOrderKnown())
			}
			check := func(store *model.RangerUserStore, want observation) []byte {
				t.Helper()
				cache, err := store.CacheJSON()
				if err != nil {
					t.Fatal(err)
				}
				if got := cacheUserNames(t, cache); !slices.Equal(got, want.Users) {
					t.Errorf("user order: got %v, want %v", got, want.Users)
				}
				if got := store.UsersByEmail(); !maps.Equal(got, want.Aliases) || len(store.AmbiguousRetrievedEmails()) != 0 {
					t.Errorf("email owners: got %v, want %v; ambiguous: %v", got, want.Aliases, store.AmbiguousRetrievedEmails())
				}
				return cache
			}
			for _, dedup := range []bool{false, true} {
				live, cached := tc.LiveFalse, tc.CacheFalse
				if dedup {
					live, cached = tc.LiveTrue, tc.CacheTrue
				}
				cache := check(raw.ForEnricher(model.UserStoreRetrieved, dedup), live)
				restored, err := model.ParseRangerUserStore(cache)
				if err != nil {
					t.Fatal(err)
				}
				check(restored.ForEnricher(model.UserStoreJackson, dedup), cached)
			}
		})
	}
}
