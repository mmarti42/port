package model

import "slices"

// RoleMappings corresponds to RangerAuthContext.getRolesForUserAndGroups.
type RoleMappings struct{ users, groups map[string][]string }

func NewRoleMappings(users, groups map[string][]string) RoleMappings {
	clone := func(src map[string][]string) map[string][]string {
		out := make(map[string][]string, len(src))
		for key, roles := range src {
			out[key] = slices.Clone(roles)
		}
		return out
	}
	return RoleMappings{clone(users), clone(groups)}
}

func (m RoleMappings) Resolve(r AccessRequest) AccessRequest {
	if len(r.UserRoles) > 0 {
		return r
	}
	r.UserRoles = slices.Clone(m.groups["public"])
	if r.User != "" {
		r.UserRoles = append(r.UserRoles, m.users[r.User]...)
	}
	for _, group := range r.UserGroups {
		r.UserRoles = append(r.UserRoles, m.groups[group]...)
	}
	return r
}
