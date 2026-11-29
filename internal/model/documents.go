package model

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"
)

// ModelObject contains the metadata inherited from RangerBaseModelObject.
// Date fields are kept in their original JSON representation because Ranger
// snapshots can contain epoch milliseconds or formatted dates.
type ModelObject struct {
	ID         *int64          `json:"id"`
	GUID       string          `json:"guid"`
	IsEnabled  *bool           `json:"isEnabled"`
	CreatedBy  string          `json:"createdBy"`
	UpdatedBy  string          `json:"updatedBy"`
	CreateTime json.RawMessage `json:"createTime"`
	UpdateTime json.RawMessage `json:"updateTime"`
	Version    *int64          `json:"version"`
}

// ServiceTags corresponds to the Apache Ranger 2.9 ServiceTags wire document.
type ServiceTags struct {
	Op               string            `json:"op"`
	ServiceName      string            `json:"serviceName"`
	TagVersion       *int64            `json:"tagVersion"`
	TagUpdateTime    json.RawMessage   `json:"tagUpdateTime"`
	TagDefinitions   map[int64]TagDef  `json:"tagDefinitions"`
	Tags             map[int64]Tag     `json:"tags"`
	ServiceResources []ServiceResource `json:"serviceResources"`
	ResourceToTagIDs TagIDMappings     `json:"resourceToTagIds"`
	IsDelta          bool              `json:"isDelta"`
	TagsChangeExtent string            `json:"tagsChangeExtent"`
	IsTagsDeduped    bool              `json:"isTagsDeduped"`
}

type TagDef struct {
	ModelObject
	Name          string            `json:"name"`
	Source        string            `json:"source"`
	AttributeDefs []TagAttributeDef `json:"attributeDefs"`
}

type TagAttributeDef struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type Tag struct {
	ModelObject
	auditFields     tagAuditMaps
	Type            string                     `json:"type"`
	Owner           *int16                     `json:"owner"`
	Attributes      map[string]string          `json:"attributes"`
	Options         map[string]json.RawMessage `json:"options"`
	ValidityPeriods []ValiditySchedule         `json:"validityPeriods"`
}

type ValiditySchedule struct {
	StartTime   string               `json:"startTime"`
	EndTime     string               `json:"endTime"`
	TimeZone    string               `json:"timeZone"`
	Recurrences []ValidityRecurrence `json:"recurrences"`
}

type ValidityRecurrence struct {
	Schedule *RecurrenceSchedule `json:"schedule"`
	Interval *ValidityInterval   `json:"interval"`
}

type RecurrenceSchedule struct {
	Minute     string `json:"minute"`
	Hour       string `json:"hour"`
	DayOfMonth string `json:"dayOfMonth"`
	DayOfWeek  string `json:"dayOfWeek"`
	Month      string `json:"month"`
	Year       string `json:"year"`
}

// Gson accepts both strings and JSON integers for Ranger recurrence expressions.
func (s *RecurrenceSchedule) UnmarshalJSON(raw []byte) error {
	var parts struct{ Minute, Hour, DayOfMonth, DayOfWeek, Month, Year json.RawMessage }
	if err := json.Unmarshal(raw, &parts); err != nil {
		return err
	}
	var next RecurrenceSchedule
	for _, field := range []struct {
		raw  json.RawMessage
		dest *string
	}{
		{parts.Minute, &next.Minute}, {parts.Hour, &next.Hour}, {parts.DayOfMonth, &next.DayOfMonth},
		{parts.DayOfWeek, &next.DayOfWeek}, {parts.Month, &next.Month}, {parts.Year, &next.Year},
	} {
		if len(field.raw) == 0 || string(field.raw) == "null" {
			continue
		}
		if field.raw[0] == '"' {
			if err := json.Unmarshal(field.raw, field.dest); err != nil {
				return err
			}
		} else {
			if _, err := strconv.ParseInt(string(field.raw), 10, 32); err != nil {
				return fmt.Errorf("invalid recurrence field %s: %w", field.raw, err)
			}
			*field.dest = string(field.raw)
		}
	}
	*s = next
	return nil
}

type ValidityInterval struct {
	Days    int `json:"days"`
	Hours   int `json:"hours"`
	Minutes int `json:"minutes"`
}

type ServiceResource struct {
	ModelObject
	ServiceName       string                    `json:"serviceName"`
	ResourceElements  map[string]PolicyResource `json:"resourceElements"`
	OwnerUser         string                    `json:"ownerUser"`
	ResourceSignature string                    `json:"resourceSignature"`
	AdditionalInfo    map[string]string         `json:"additionalInfo"`
}

type RangerRoles struct {
	retrievedUsers func() *roleUserMapping
	ServiceName    string          `json:"serviceName"`
	RoleVersion    *int64          `json:"roleVersion"`
	RoleUpdateTime json.RawMessage `json:"roleUpdateTime"`
	RangerRoles    []Role          `json:"rangerRoles"`
}

type Role struct {
	ModelObject
	Name          string                     `json:"name"`
	Description   string                     `json:"description"`
	Options       map[string]json.RawMessage `json:"options"`
	Users         []RoleMember               `json:"users"`
	Groups        []RoleMember               `json:"groups"`
	Roles         []RoleMember               `json:"roles"`
	CreatedByUser string                     `json:"createdByUser"`
}

type RoleMember struct {
	Name    string `json:"name"`
	IsAdmin bool   `json:"isAdmin"`
}

type RangerUserStore struct {
	display             *userStoreDisplay
	UserStoreVersion    *int64                       `json:"userStoreVersion"`
	UserStoreUpdateTime json.RawMessage              `json:"userStoreUpdateTime"`
	UserAttrMapping     map[string]map[string]string `json:"userAttrMapping"`
	GroupAttrMapping    map[string]map[string]string `json:"groupAttrMapping"`
	UserGroupMapping    map[string][]string          `json:"userGroupMapping"`
	UserCloudIDMapping  map[string]string            `json:"userCloudIdMapping"`
	GroupCloudIDMapping map[string]string            `json:"groupCloudIdMapping"`
}

func ParseServiceTags(data []byte) (*ServiceTags, error) {
	return parseDocument[ServiceTags](data)
}

func ParseRangerRoles(data []byte) (*RangerRoles, error) {
	return parseDocument[RangerRoles](data)
}

func ParseRangerUserStore(data []byte) (*RangerUserStore, error) {
	return parseDocument[RangerUserStore](data)
}

func parseDocument[T any](data []byte) (*T, error) {
	var doc *T
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode %T: %w", doc, err)
	}
	if doc == nil {
		return nil, fmt.Errorf("decode %T: expected an object, received null", doc)
	}
	return doc, nil
}

// RoleIndex holds the effective roles of each user and group, as computed by
// RangerRolesUtil. A containing role inherits all users and groups of its members.
type RoleIndex struct {
	byUser  map[string]map[string]struct{}
	byGroup map[string]map[string]struct{}
	members func() map[string]*roleMembers
}

type roleMembers struct{ users, groups []string }

// MembersForRoles returns the effective users and groups in a set of Ranger
// roles, including principals inherited through nested roles.
func (idx *RoleIndex) MembersForRoles(roles []string) (users, groups []string) {
	members := idx.members()
	for _, role := range roles {
		if m := members[role]; m != nil {
			users = append(users, m.users...)
			groups = append(groups, m.groups...)
		}
	}
	slices.Sort(users)
	slices.Sort(groups)
	return slices.Compact(users), slices.Compact(groups)
}

// Most installations keep role names in ACLs. Only build the reverse
// membership index when the first policy requests expansion.
func (idx *RoleIndex) invert() map[string]*roleMembers {
	result := make(map[string]*roleMembers)
	for i, mapping := range []map[string]map[string]struct{}{idx.byUser, idx.byGroup} {
		for name, roles := range mapping {
			for role := range roles {
				m := result[role]
				if m == nil {
					m = new(roleMembers)
					result[role] = m
				}
				if i == 0 {
					m.users = append(m.users, name)
				} else {
					m.groups = append(m.groups, name)
				}
			}
		}
	}
	return result
}

func NewRoleIndex(doc *RangerRoles) *RoleIndex {
	index := &RoleIndex{
		byUser:  make(map[string]map[string]struct{}),
		byGroup: make(map[string]map[string]struct{}),
	}
	index.members = sync.OnceValue(index.invert)
	if doc == nil {
		return index
	}
	byName := make(map[string]*Role, len(doc.RangerRoles))
	for i := range doc.RangerRoles {
		role := &doc.RangerRoles[i]
		byName[role.Name] = role
	}
	for _, root := range byName {
		pending := []*Role{root}
		seen := map[string]bool{root.Name: true}
		for len(pending) > 0 {
			role := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			addRoleMembers(index.byUser, role.Users, root.Name)
			addRoleMembers(index.byGroup, role.Groups, root.Name)
			for _, member := range role.Roles {
				if child := byName[member.Name]; child != nil && !seen[member.Name] {
					seen[member.Name] = true
					pending = append(pending, child)
				}
			}
		}
	}
	return index
}

func addRoleMembers(mapping map[string]map[string]struct{}, members []RoleMember, role string) {
	for _, member := range members {
		if mapping[member.Name] == nil {
			mapping[member.Name] = make(map[string]struct{})
		}
		mapping[member.Name][role] = struct{}{}
	}
}

// RolesForUserAndGroups follows RangerAuthContext, including roles granted to
// the public group even if the caller supplies no groups. It returns sorted names.
func (idx *RoleIndex) RolesForUserAndGroups(user string, groups []string) []string {
	roles := make(map[string]struct{})
	// RangerRolesUtil retains empty member names only in role-to-principal
	// mappings. Its forward user/group-to-role mappings skip them.
	if user != "" {
		maps.Copy(roles, idx.byUser[user])
	}
	maps.Copy(roles, idx.byGroup["public"])
	for _, group := range groups {
		if group != "" {
			maps.Copy(roles, idx.byGroup[group])
		}
	}
	return slices.Sorted(maps.Keys(roles))
}
