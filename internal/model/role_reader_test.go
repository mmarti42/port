package model

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

func TestRoleReadersAgainstRanger(t *testing.T) {
	file, err := os.Open("../../testdata/greenplum/userstore/role-readers.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	type observed struct {
		Hashes      map[string]int32
		Memberships map[string][]string
		Users       []string
	}
	var cases []struct {
		Name            string
		Roles           json.RawMessage
		Embedded, Admin observed
	}
	if err = json.NewDecoder(gz).Decode(&cases); err != nil || len(cases) != 48 {
		t.Fatalf("role fixtures: %d, %v", len(cases), err)
	}
	for _, c := range cases {
		for _, reader := range []RoleReader{EmbeddedRoleReader, AdminRoleReader} {
			want := c.Embedded
			if reader == AdminRoleReader {
				want = c.Admin
			}
			roles, err := ParseRetrievedRoles(c.Roles, reader)
			if err != nil || roles.OrderedRoleUsers() == nil {
				t.Fatalf("%s/%d mapping: %v", c.Name, reader, err)
			}
			for _, r := range roles.RangerRoles {
				hash, ok := rangerRoleHash(&r, reader)
				if !ok || int32(hash) != want.Hashes[r.Name] {
					t.Fatalf("%s/%d %s: hash %d, Java %d", c.Name, reader, r.Name, int32(hash), want.Hashes[r.Name])
				}
			}
			var users []string
			for user, grants := range roles.OrderedRoleUsers() {
				users = append(users, user)
				if !slices.Equal(grants, want.Memberships[user]) {
					t.Errorf("%s/%d %s grants %v, Java %v", c.Name, reader, user, grants, want.Memberships[user])
				}
			}
			if !slices.Equal(users, want.Users) {
				t.Errorf("%s/%d users %v, Java %v", c.Name, reader, users, want.Users)
			}
		}
	}
}

func TestRoleReaderEvidenceNeedsTheActualDelivery(t *testing.T) {
	raw := []byte(`{"rangerRoles":[{"name":"staff","users":[{"name":"reader"}]}],"retrievedUsers":{"reader":["staff"]}}`)
	doc, err := ParseRangerRoles(raw)
	if err != nil || doc.OrderedRoleUsers() != nil {
		t.Fatal("plain JSON acquired transport evidence")
	}
	for _, packet := range []string{
		`{"rangerRoles":[{"name":"staff","roles":null}]}`,
		`{"rangerRoles":[{"name":"staff","users":[{"name":"x"}]},{"name":"staff","users":[{"name":"y"}]}]}`,
	} {
		doc, err := ParseRetrievedRoles([]byte(packet), EmbeddedRoleReader)
		if err != nil || doc.OrderedRoleUsers() != nil {
			t.Fatal("claimed a single order for an unsupported role set")
		}
	}
	names := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"}
	hashes := make(map[string]uint32)
	if sortRoleSet(names, hashes) {
		t.Fatal("inferred the identityHashCode tie break of a treeified role bucket")
	}
}
