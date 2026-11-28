package model

import (
	"math"
	"slices"
	"strings"
)

const (
	SuperUserAccess   = "_super_user"
	SuperUsersConfig  = "ranger.plugin.super.users"
	SuperGroupsConfig = "ranger.plugin.super.groups"
)

// SuperPrincipals is the union of plugin-local and Admin-provided memberships.
type SuperPrincipals struct{ users, groups map[string]bool }

func NewSuperPrincipals(config map[string]*string, users, groups []string) SuperPrincipals {
	set := func(local []string, key string) map[string]bool {
		out := make(map[string]bool, len(local))
		for _, n := range local {
			out[n] = true
		}
		if value := config[key]; value != nil {
			for item := range strings.SplitSeq(*value, ",") {
				if n := strings.TrimSpace(item); n != "" {
					out[n] = true
				}
			}
		}
		return out
	}
	return SuperPrincipals{users: set(users, SuperUsersConfig), groups: set(groups, SuperGroupsConfig)}
}

func (s SuperPrincipals) Contains(user string, groups []string) bool {
	return s.users[user] || slices.ContainsFunc(groups, func(g string) bool { return s.groups[g] })
}

// InitialResult reproduces RangerPolicyEngineImpl's reserved superuser
// decision before the tag and resource repositories determine audit.
func (r AccessRequest) InitialResult() (AccessResult, int) {
	out := AccessResult{PolicyID: -1}
	if r.SuperUser || r.AccessType == SuperUserAccess {
		out.IsAllowed = r.SuperUser
		out.IsAccessDetermined = true
		return out, math.MaxInt32
	}
	return out, 0
}
