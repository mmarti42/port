package model

import (
	"slices"
	"testing"
)

func TestServiceTagsDocument(t *testing.T) {
	const tagID int64 = 9007199254740993
	const resourceID int64 = 9007199254740995
	doc, err := ParseServiceTags([]byte(`{
		"op":"add_or_update","serviceName":"synthetic-gp",
		"tagVersion":0,"tagUpdateTime":1700000000123,"isDelta":true,
		"tagsChangeExtent":"TAGS","isTagsDeduped":true,
		"tagDefinitions":{"11":{"id":11,"name":"sampleTag","source":"synthetic",
			"attributeDefs":[{"name":"level","type":"string"}]}},
		"tags":{"9007199254740993":{"id":9007199254740993,"guid":"tag-guid",
			"type":"sampleTag","owner":1,"attributes":{"level":"sample"},
			"options":{"marker":9007199254740997},"validityPeriods":[{
				"startTime":"2025/01/01 00:00:00","endTime":"2025/02/01 00:00:00","timeZone":"UTC",
				"recurrences":[{"schedule":{"dayOfWeek":"1,3","year":"*"},"interval":{"hours":2}}]}]}},
		"serviceResources":[{"id":9007199254740995,"version":2,"isEnabled":false,
			"serviceName":"synthetic-gp","resourceElements":{"database":{"values":["fixture"],"isExcludes":true}},
			"resourceSignature":"sig","ownerUser":"fixture_owner","additionalInfo":{"source":"test"}}],
		"resourceToTagIds":{"9007199254740995":[9007199254740993]},"futureField":true
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if doc.TagVersion == nil || *doc.TagVersion != 0 || string(doc.TagUpdateTime) != "1700000000123" ||
		doc.Op != "add_or_update" || !doc.IsDelta || !doc.IsTagsDeduped || doc.TagsChangeExtent != "TAGS" {
		t.Fatalf("incorrect document metadata: %+v", doc)
	}
	def := doc.TagDefinitions[11]
	if def.Name != "sampleTag" || len(def.AttributeDefs) != 1 || def.AttributeDefs[0].Type != "string" {
		t.Fatalf("incorrect definition: %+v", def)
	}
	tag := doc.Tags[tagID]
	if tag.ID == nil || *tag.ID != tagID || tag.GUID != "tag-guid" || tag.Owner == nil || *tag.Owner != 1 ||
		tag.Type != def.Name || tag.Attributes["level"] != "sample" || string(tag.Options["marker"]) != "9007199254740997" {
		t.Fatalf("incorrect tag: %+v", tag)
	}
	schedule := tag.ValidityPeriods[0]
	recurrence := schedule.Recurrences[0]
	if schedule.TimeZone != "UTC" || recurrence.Schedule.DayOfWeek != "1,3" || recurrence.Interval.Hours != 2 {
		t.Fatalf("incorrect validity period: %+v", schedule)
	}
	resource := doc.ServiceResources[0]
	db := resource.ResourceElements["database"]
	if resource.ID == nil || *resource.ID != resourceID || resource.IsEnabled == nil || *resource.IsEnabled ||
		resource.OwnerUser != "fixture_owner" || resource.AdditionalInfo["source"] != "test" ||
		!db.IsExcludes || !slices.Equal(db.Values, []string{"fixture"}) ||
		!slices.Equal(doc.ResourceToTagIDs[resourceID], []int64{tagID}) {
		t.Fatalf("incorrect tag assignment: %+v, %+v", resource, doc.ResourceToTagIDs)
	}
}

func TestRangerRolesAndInheritedMembership(t *testing.T) {
	doc, err := ParseRangerRoles([]byte(`{
		"serviceName":"synthetic-gp","roleVersion":17,"roleUpdateTime":"2025-01-01T00:00:00Z",
		"rangerRoles":[
			{"name":"leaf","id":21,"description":"example","createdByUser":"fixture_owner",
			 "users":[{"name":"fixture_member","isAdmin":true},{"name":""}],
			 "groups":[{"name":"fixture_group"}],"options":{"extra":[true]}},
			{"name":"middle","roles":[{"name":"leaf"},{"name":"cycle"},{"name":"absent"}]},
			{"name":"cycle","roles":[{"name":"middle","isAdmin":true}]},
			{"name":"outer","roles":[{"name":"middle"},{"name":"leaf"}]},
			{"name":"publicRole","groups":[{"name":"public"}]},
			{"name":"publicParent","roles":[{"name":"publicRole"}]},
			{"name":"caseSensitive","groups":[{"name":"Fixture_Group"}]},
			{"name":"self","roles":[{"name":"self"}]}
		]}`))
	if err != nil {
		t.Fatal(err)
	}
	leaf := doc.RangerRoles[0]
	if leaf.ID == nil || *leaf.ID != 21 || leaf.CreatedByUser != "fixture_owner" ||
		!leaf.Users[0].IsAdmin || string(leaf.Options["extra"]) != "[true]" ||
		doc.RoleVersion == nil || *doc.RoleVersion != 17 || string(doc.RoleUpdateTime) != `"2025-01-01T00:00:00Z"` {
		t.Fatalf("incorrect role metadata: %+v", doc)
	}
	index := NewRoleIndex(doc)
	all := []string{"cycle", "leaf", "middle", "outer", "publicParent", "publicRole"}
	for _, tc := range []struct {
		name, user string
		groups     []string
		want       []string
	}{
		{"user", "fixture_member", nil, all},
		{"group", "fixture_stranger", []string{"fixture_group"}, all},
		{"multiple paths", "fixture_member", []string{"public", "fixture_group", "fixture_group"}, all},
		{"anonymous", "", nil, []string{"publicParent", "publicRole"}},
		{"name case", "FIXTURE_MEMBER", []string{"Fixture_Group"}, []string{"caseSensitive", "publicParent", "publicRole"}},
		{"unresolved role", "absent", []string{"absent"}, []string{"publicParent", "publicRole"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := index.RolesForUserAndGroups(tc.user, tc.groups); !slices.Equal(got, tc.want) {
				t.Fatalf("roles = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRangerUserStoreDocument(t *testing.T) {
	doc, err := ParseRangerUserStore([]byte(`{
		"userStoreVersion":9007199254740993,"userStoreUpdateTime":1700000000123,
		"userAttrMapping":{"fixture_member":{"region":"north"}},
		"groupAttrMapping":{"fixture_group":{"level":"3"}},
		"userGroupMapping":{"fixture_member":["fixture_group","review"]},
		"userCloudIdMapping":{"cloud-user-id":"fixture_member"},
		"groupCloudIdMapping":{"cloud-group-id":"fixture_group"}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if doc.UserStoreVersion == nil || *doc.UserStoreVersion != 9007199254740993 ||
		string(doc.UserStoreUpdateTime) != "1700000000123" ||
		doc.UserAttrMapping["fixture_member"]["region"] != "north" || doc.GroupAttrMapping["fixture_group"]["level"] != "3" ||
		doc.UserCloudIDMapping["cloud-user-id"] != "fixture_member" || doc.GroupCloudIDMapping["cloud-group-id"] != "fixture_group" ||
		!slices.Equal(doc.UserGroupMapping["fixture_member"], []string{"fixture_group", "review"}) {
		t.Fatalf("incorrect user store: %+v", doc)
	}
}

func TestSparseDocuments(t *testing.T) {
	doc, err := ParseRangerRoles([]byte(`{"roleVersion":0,"roleUpdateTime":1700000000123}`))
	if err != nil || doc.RoleVersion == nil || *doc.RoleVersion != 0 {
		t.Fatalf("empty roles: %+v, %v", doc, err)
	}
	for _, empty := range []*RangerRoles{doc, nil} {
		if got := NewRoleIndex(empty).RolesForUserAndGroups("fixture_member", nil); len(got) != 0 {
			t.Fatalf("unexpected roles for empty snapshot: %v", got)
		}
	}
	tags, err := ParseServiceTags([]byte(`{"serviceName":"synthetic-gp","tagsChangeExtent":"ALL"}`))
	if err != nil || tags.TagVersion != nil || tags.IsDelta || len(tags.ResourceToTagIDs) != 0 {
		t.Fatalf("sparse tags: %+v, %v", tags, err)
	}
	store, err := ParseRangerUserStore([]byte(`{"userStoreVersion":-1}`))
	if err != nil || len(store.UserAttrMapping) != 0 || store.UserStoreVersion == nil || *store.UserStoreVersion != -1 {
		t.Fatalf("sparse user store: %+v, %v", store, err)
	}
}

func TestInvalidDocuments(t *testing.T) {
	for _, raw := range []string{"", "null", "[]", "{} {}", `{"tags":{"not-an-id":{}}}`, `{"resourceToTagIds":{"2":["x"]}}`} {
		if doc, err := ParseServiceTags([]byte(raw)); err == nil || doc != nil {
			t.Errorf("accepted invalid ServiceTags %q", raw)
		}
	}
	if doc, err := ParseRangerRoles([]byte(`{"rangerRoles":[{"users":["fixture_member"]}]}`)); err == nil || doc != nil {
		t.Fatal("accepted a string in place of RoleMember")
	}
	if doc, err := ParseRangerUserStore([]byte(`{"userGroupMapping":{"fixture_member":"fixture_group"}}`)); err == nil || doc != nil {
		t.Fatal("accepted a string in place of a group list")
	}
}
