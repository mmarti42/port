package model

import (
	"encoding/json"

	"github.com/mmarti42/port/internal/jtext"
)

type plainRole Role

type roleWire struct {
	plainRole
	Name        jtext.String    `json:"name"`
	Description jtext.String    `json:"description"`
	Options     jtext.RawObject `json:"options"`
}

func (r *Role) UnmarshalJSON(raw []byte) error {
	var v roleWire
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	*r = Role(v.plainRole)
	r.Name = string(v.Name)
	r.Description = string(v.Description)
	r.Options = v.Options
	return nil
}
func (r Role) MarshalJSON() ([]byte, error) {
	return json.Marshal(roleWire{plainRole: plainRole(r), Name: jtext.String(r.Name), Description: jtext.String(r.Description), Options: r.Options})
}
func (r *RoleMember) UnmarshalJSON(raw []byte) error {
	var v struct {
		Name    jtext.String `json:"name"`
		IsAdmin bool         `json:"isAdmin"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	*r = RoleMember{string(v.Name), v.IsAdmin}
	return nil
}
func (r RoleMember) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Name    jtext.String `json:"name"`
		IsAdmin bool         `json:"isAdmin"`
	}{jtext.String(r.Name), r.IsAdmin})
}

func mapNames[V any](src map[string]V, name func(string) string, value func(V) V) map[string]V {
	if src == nil {
		return nil
	}
	out := make(map[string]V, len(src))
	for k, v := range src {
		out[name(k)] = value(v)
	}
	return out
}
func nameList(src []string, mapName func(string) string) []string {
	if src == nil {
		return nil
	}
	out := make([]string, len(src))
	for i, s := range src {
		out[i] = mapName(s)
	}
	return out
}
func (s RangerUserStore) projectNames(name func(string) string) RangerUserStore {
	attrs := func(v map[string]string) map[string]string { return mapNames(v, name, name) }
	s.UserAttrMapping = mapNames(s.UserAttrMapping, name, attrs)
	s.GroupAttrMapping = mapNames(s.GroupAttrMapping, name, attrs)
	s.UserGroupMapping = mapNames(s.UserGroupMapping, name, func(v []string) []string { return nameList(v, name) })
	s.UserCloudIDMapping = mapNames(s.UserCloudIDMapping, name, name)
	s.GroupCloudIDMapping = mapNames(s.GroupCloudIDMapping, name, name)
	if s.display != nil {
		d := *s.display
		d.users = nameList(d.users, name)
		d.groups = nameList(d.groups, name)
		d.memberships = nameList(d.memberships, name)
		d.references = d.references.project(name)
		s.display = &d
	}
	return s
}
