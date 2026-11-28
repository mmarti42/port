package audit

import (
	"github.com/mmarti42/port/internal/model"
	"slices"
	"strings"
)

const (
	ExcludeUsers  = "ranger.plugin.audit.exclude.users"
	ExcludeGroups = "ranger.plugin.audit.exclude.groups"
	ExcludeRoles  = "ranger.plugin.audit.exclude.roles"
)

type Exclusions struct{ users, groups, roles map[string]bool }

func NewExclusions(config map[string]*string, users, groups, roles []string) Exclusions {
	names := func(key string, plugin []string) map[string]bool {
		result := make(map[string]bool, len(plugin))
		for _, name := range plugin {
			result[name] = true
		}
		if csv := config[key]; csv != nil {
			for value := range strings.SplitSeq(*csv, ",") {
				if s := strings.TrimSpace(value); s != "" {
					result[s] = true
				}
			}
		}
		return result
	}
	return Exclusions{names(ExcludeUsers, users), names(ExcludeGroups, groups), names(ExcludeRoles, roles)}
}

func (e Exclusions) Matches(r model.AccessRequest) bool {
	return e.users[r.User] || slices.ContainsFunc(r.UserGroups, func(name string) bool { return e.groups[name] }) || slices.ContainsFunc(r.UserRoles, func(name string) bool { return e.roles[name] })
}
