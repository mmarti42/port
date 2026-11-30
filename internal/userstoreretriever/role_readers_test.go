package userstoreretriever

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestRoleMetadataOwnersAgainstRanger(t *testing.T) {
	data, err := os.ReadFile("../../testdata/greenplum/userstore/role-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Name, Raw       string
		Embedded, Admin struct{ Owner, DedupOwner string }
	}
	if err := json.Unmarshal(data, &rows); err != nil || len(rows) != 39 {
		t.Fatalf("metadata profiles %d: %v", len(rows), err)
	}
	for _, row := range rows {
		for _, reader := range []model.RoleReader{model.EmbeddedRoleReader, model.AdminRoleReader} {
			observation := row.Embedded
			if reader == model.AdminRoleReader {
				observation = row.Admin
			}
			roles, err := model.ParseRetrievedRoles([]byte(row.Raw), reader)
			if err != nil {
				t.Fatal(err)
			}
			opt := "attrName=_emailAddress"
			ret, err := New(map[string]*string{"retriever_1_role": &opt}, Environment{DecodedRoleMembers: true,
				GetRolesIfUpdated: func(context.Context, int64, int64) (*model.RangerRoles, error) { return roles, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			store, err := ret.Refresh(t.Context(), 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, dedup := range []bool{false, true} {
				live := store.ForEnricher(model.UserStoreRetrieved, dedup)
				want := observation.Owner
				if dedup {
					want = observation.DedupOwner
				}
				const email = "shared@lab.test"
				if got := live.UsersByEmail()[email]; got != want || live.AmbiguousRetrievedEmails()[email] {
					t.Errorf("%s/%d dedup=%t got %q ambiguous=%t, Ranger %q", row.Name, reader, dedup, got, live.AmbiguousRetrievedEmails()[email], want)
				}
			}
		}
	}
}

func TestDecodedRoleOwnersAgainstRanger(t *testing.T) {
	f, err := os.Open("../../testdata/greenplum/userstore/role-readers.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	type observed struct {
		Owner string
		Attrs attributes
	}
	var rows []struct {
		Name            string
		Roles           json.RawMessage
		Embedded, Admin observed
	}
	if err = json.NewDecoder(gz).Decode(&rows); err != nil || len(rows) != 48 {
		t.Fatalf("read %d: %v", len(rows), err)
	}
	for _, row := range rows {
		for _, reader := range []model.RoleReader{model.EmbeddedRoleReader, model.AdminRoleReader} {
			want := row.Embedded
			if reader == model.AdminRoleReader {
				want = row.Admin
			}
			roles, err := model.ParseRetrievedRoles(row.Roles, reader)
			if err != nil {
				t.Fatal(err)
			}
			email, scope := "attrName=_emailAddress", "attrName=scope"
			ret, err := New(map[string]*string{"retriever_1_role": &email, "retriever_2_role": &scope}, Environment{
				DecodedRoleMembers: true,
				GetRolesIfUpdated:  func(context.Context, int64, int64) (*model.RangerRoles, error) { return roles, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			store, err := ret.Refresh(context.Background(), 0)
			if err != nil {
				t.Fatal(err)
			}
			live := store.ForEnricher(model.UserStoreRetrieved, false)
			if !store.RetrievedOrderKnown() || live.AmbiguousRetrievedEmails()["shared@lab.test"] ||
				live.UsersByEmail()["shared@lab.test"] != want.Owner || !reflect.DeepEqual(live.UserAttrMapping, want.Attrs) {
				t.Fatalf("%s/%d attrs %v and owner %v, Java %v and %s", row.Name, reader, live.UserAttrMapping, live.UsersByEmail(), want.Attrs, want.Owner)
			}
		}
	}
}
