// Package resourceacl builds RangerResourceACLs for a resource, independently
// of a particular user's access decision.
package resourceacl

import (
	"maps"
	"slices"
	"strings"

	"github.com/mmarti42/port/internal/model"
)

// Decision values are the RangerPolicyEvaluator.ACCESS_* constants.
type Decision int

const (
	Denied       Decision = -1
	Undetermined Decision = 0
	Allowed      Decision = 1
	Conditional  Decision = 2
)

type AccessResult struct {
	Result        Decision `json:"result"`
	IsFinal       bool     `json:"isFinal"`
	PolicyID      int64    `json:"policyId"`
	PolicyVersion *int64   `json:"policyVersion"`
	Reason        string   `json:"reason,omitempty"`
}

type PrincipalACLs map[string]map[string]AccessResult

type ACLs struct {
	Users      PrincipalACLs `json:"users"`
	Groups     PrincipalACLs `json:"groups"`
	Roles      PrincipalACLs `json:"roles"`
	DataMasks  []Transform   `json:"dataMasks"`
	RowFilters []Transform   `json:"rowFilters"`
}

type Transform struct {
	Users         []string             `json:"users"`
	Groups        []string             `json:"groups"`
	Roles         []string             `json:"roles"`
	AccessTypes   []string             `json:"accessTypes"`
	IsConditional bool                 `json:"isConditional"`
	MaskInfo      *model.DataMaskInfo  `json:"maskInfo,omitempty"`
	FilterInfo    *model.RowFilterInfo `json:"filterInfo,omitempty"`
}

func emptyACLs() ACLs {
	return ACLs{Users: PrincipalACLs{}, Groups: PrincipalACLs{}, Roles: PrincipalACLs{}, DataMasks: []Transform{}, RowFilters: []Transform{}}
}

func (m PrincipalACLs) permissions(name string) map[string]AccessResult {
	if m[name] == nil {
		m[name] = make(map[string]AccessResult)
	}
	return m[name]
}

func (a ACLs) prunePublic() {
	for permission, public := range a.Groups["public"] {
		if public.Result != Allowed && public.Result != Denied {
			continue
		}
		for _, principals := range []struct {
			entries PrincipalACLs
			groups  bool
		}{{a.Users, false}, {a.Groups, true}} {
			for name, rights := range principals.entries {
				if principals.groups && name == "public" {
					continue
				}
				if right, exists := rights[permission]; exists && public.Reason != "" && right.Reason == "" {
					rights[permission] = public
				}
				if !rights[permission].IsFinal {
					delete(rights, permission)
				}
				if len(rights) == 0 {
					delete(principals.entries, name)
				}
			}
		}
	}
}

func (a ACLs) finalize() {
	a.prunePublic()
	for _, principals := range []PrincipalACLs{a.Users, a.Groups, a.Roles} {
		for _, rights := range principals {
			for key, entry := range rights {
				entry.IsFinal = true
				rights[key] = entry
			}
		}
	}
}

func mergeACLs(target, source PrincipalACLs, p model.Policy, conditional bool) {
	for name, rights := range source {
		if len(rights) == 0 {
			continue
		}
		dest := target.permissions(name)
		for key, entry := range rights {
			if dest[key].Reason != "" {
				continue
			}
			if entry.Reason != "" {
				entry.PolicyVersion = cloneValue(entry.PolicyVersion)
				dest[key] = entry
				continue
			}
			decision := entry.Result
			if conditional {
				decision = Conditional
			} else if decision == Undetermined {
				decision = Denied
			}
			prev, exists := dest[key]
			if exists && decision == Conditional {
				continue
			}
			if !prev.IsFinal {
				prev.Result = decision
				prev.IsFinal = decision == Denied
			}
			// Ranger's setPolicy is independent of setResult's final flag.
			prev.PolicyID, prev.PolicyVersion = p.ID, cloneValue(p.Version)
			dest[key] = prev
		}
	}
}

// DeniedServiceACLs reports final denials when a service selector cannot be
// evaluated. Service tag assignments and audit filters have no policy ID.
func DeniedServiceACLs(def model.ServiceDef, reason string) ACLs {
	return disabledJavaScriptSummary(model.Policy{ID: -1, IsDenyAllElse: true}, def, reason)
}

// A blocked policy describes a denial for each base item's principal and right.
// The REST permissions endpoint enumerates principals without a requesting user.
func disabledJavaScriptSummary(p model.Policy, def model.ServiceDef, reason string) ACLs {
	out := emptyACLs()
	add := func(item model.PolicyItem) {
		item.Conditions = nil
		item.Accesses = slices.DeleteFunc(slices.Clone(item.Accesses), func(a model.PolicyItemAccess) bool {
			return a.IsAllowed != nil && !*a.IsAllowed
		})
		out.process([]model.PolicyItem{item}, deny, false, def)
	}
	switch p.PolicyType {
	case model.DataMask:
		for _, item := range p.DataMaskPolicyItems {
			add(item.PolicyItem)
		}
	case model.RowFilter:
		for _, item := range p.RowFilterPolicyItems {
			add(item.PolicyItem)
		}
	default:
		for _, item := range p.PolicyItems {
			add(item)
		}
		for _, item := range p.DenyPolicyItems {
			add(item)
		}
	}
	if p.IsDenyAllElse {
		out.denyAllElse(def)
	}
	for _, principals := range []PrincipalACLs{out.Users, out.Groups, out.Roles} {
		for _, rights := range principals {
			for permission := range rights {
				rights[permission] = AccessResult{Result: Denied, IsFinal: true, PolicyID: p.ID,
					PolicyVersion: p.Version, Reason: reason}
			}
		}
	}
	return out
}

func cloneValue[T any](v *T) *T {
	if v == nil {
		return nil
	}
	x := *v
	return &x
}

type itemKind int

const (
	deny itemKind = iota
	denyExcept
	allow
	allowExcept
)

func (m PrincipalACLs) add(name, permission string, kind itemKind, decision Decision) {
	rights := m.permissions(name)
	prev, exists := rights[permission]
	if !exists {
		if kind == allow || kind == deny {
			rights[permission] = AccessResult{Result: decision}
		}
		return
	}
	result := prev.Result
	switch decision {
	case Denied:
		if result == Conditional {
			result = Denied
		} else if kind == deny {
			result = max(Denied, result+Denied)
		} else {
			result = max(Undetermined, result+Denied)
		}
	case Allowed:
		if result == Conditional {
			if kind == allow {
				result = Allowed
			}
		} else if kind == allow {
			result = min(Allowed, result+Allowed)
		} else {
			result = min(Undetermined, result+Allowed)
		}
	case Conditional:
		if result == Undetermined {
			result = Conditional
		}
	}
	rights[permission] = AccessResult{Result: result}
}

func isPublic(item model.PolicyItem) bool {
	return slices.Contains(item.Groups, "public") || slices.Contains(item.Users, "{USER}")
}

func uncertainExceptions(items, exceptions []model.PolicyItem) bool {
	if len(exceptions) == 0 {
		return false
	}
	for _, item := range exceptions {
		if len(item.Conditions) > 0 || len(item.Groups) > 0 && !slices.Contains(item.Groups, "public") {
			return true
		}
	}
	return slices.ContainsFunc(items, isPublic) && !slices.ContainsFunc(exceptions, isPublic)
}

func itemAccess(item model.PolicyItem, def model.ServiceDef) map[string]bool {
	accesses := make(map[string]bool)
	for _, access := range item.Accesses {
		accesses[access.Type] = true
	}
	if item.DelegateAdmin {
		accesses["_admin"] = true
	}
	for _, access := range def.AccessTypes {
		if slices.ContainsFunc(item.Accesses, func(grant model.PolicyItemAccess) bool { return strings.EqualFold(grant.Type, access.Name) }) {
			for _, implied := range access.ImpliedGrants {
				accesses[implied] = true
			}
		}
	}
	return accesses
}

func (a ACLs) process(items []model.PolicyItem, kind itemKind, conditional bool, def model.ServiceDef) {
	for _, item := range items {
		result := Allowed
		if kind == deny || kind == allowExcept {
			result = Denied
		}
		if conditional || len(item.Conditions) > 0 {
			if kind == denyExcept || kind == allowExcept {
				continue
			}
			result = Conditional
		}
		for right := range itemAccess(item, def) {
			for _, name := range item.Users {
				if name != "{USER}" && strings.TrimSpace(name) != "" {
					a.Users.add(name, right, kind, result)
				}
			}
			for _, name := range item.Groups {
				if name != "public" {
					a.Groups.add(name, right, kind, result)
				}
			}
			if isPublic(item) {
				a.Groups.add("public", right, kind, result)
			}
			for _, name := range item.Roles {
				a.Roles.add(name, right, kind, result)
			}
		}
	}
}

func summarize(p model.Policy, def model.ServiceDef) ACLs {
	a := emptyACLs()
	for _, group := range []struct {
		items, exceptions   []model.PolicyItem
		kind, exceptionKind itemKind
	}{
		{p.DenyPolicyItems, p.DenyExceptions, deny, denyExcept}, {p.PolicyItems, p.AllowExceptions, allow, allowExcept},
	} {
		conditional := uncertainExceptions(group.items, group.exceptions)
		a.process(group.items, group.kind, conditional, def)
		if !conditional {
			a.process(group.exceptions, group.exceptionKind, false, def)
		}
	}
	a.prunePublic()
	if p.IsDenyAllElse {
		a.denyAllElse(def)
	}
	return a
}

func (a ACLs) denyAllElse(def model.ServiceDef) {
	for _, access := range def.AccessTypes {
		if strings.EqualFold(access.Name, "all") {
			continue
		}
		for _, principals := range []PrincipalACLs{a.Users, a.Groups} {
			for _, rights := range principals {
				if rights[access.Name].Result == Undetermined {
					rights[access.Name] = AccessResult{Result: Denied}
				}
			}
		}
	}
	public := a.Groups.permissions("public")
	for _, access := range def.AccessTypes {
		if _, exists := public[access.Name]; exists || strings.EqualFold(access.Name, "all") {
			continue
		}
		result := Denied
		for _, rights := range a.Users {
			if rights[access.Name].Result != Denied {
				result = Conditional
			}
		}
		for name, rights := range a.Groups {
			if name != "public" && rights[access.Name].Result != Denied {
				result = Conditional
			}
		}
		public[access.Name] = AccessResult{Result: result}
	}
}

func unique(values []string) []string {
	keys := make(map[string]bool, len(values))
	for _, value := range values {
		keys[value] = true
	}
	return append([]string{}, slices.Sorted(maps.Keys(keys))...)
}

func transform(item model.TransformItem, conditional bool) Transform {
	users, groups := slices.Clone(item.Users), slices.Clone(item.Groups)
	if slices.Contains(users, "{USER}") {
		users = slices.DeleteFunc(users, func(name string) bool { return name == "{USER}" })
		groups = append(groups, "public")
	}
	var accesses []string
	for _, access := range item.Accesses {
		accesses = append(accesses, access.Type)
	}
	result := Transform{Users: unique(users), Groups: unique(groups), Roles: unique(item.Roles), AccessTypes: unique(accesses),
		IsConditional: conditional || len(item.Conditions) > 0 || slices.Contains(users, "{OWNER}")}
	if info := item.DataMaskInfo; info != nil {
		result.MaskInfo = &model.DataMaskInfo{DataMaskType: cloneValue(info.DataMaskType), ConditionExpr: cloneValue(info.ConditionExpr), ValueExpr: cloneValue(info.ValueExpr)}
	}
	if info := item.RowFilterInfo; info != nil {
		result.FilterInfo = &model.RowFilterInfo{FilterExpr: cloneValue(info.FilterExpr)}
	}
	return result
}
