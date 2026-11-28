package resourceacl

import (
	"slices"
	"sync"

	"github.com/mmarti42/port/internal/model"
)

// RangerDefaultPolicyEvaluator builds its PolicyACLSummary on first use.
// The membership at that time remains attached to that evaluator.
type resolvedSummary struct {
	once   sync.Once
	policy *model.Policy
	access ACLs
}

func (p *compiledPolicy) forRoles(roles *model.RoleIndex) (*model.Policy, ACLs) {
	if roles == nil {
		return &p.policy, p.access
	}
	summary := &p.resolved
	summary.once.Do(func() {
		copy := p.policy
		summary.policy = &copy
		if p.policy.PolicyType == 0 {
			summary.policy.PolicyItems = resolveItems(roles, p.policy.PolicyItems)
			summary.policy.DenyPolicyItems = resolveItems(roles, p.policy.DenyPolicyItems)
			summary.policy.AllowExceptions = resolveItems(roles, p.policy.AllowExceptions)
			summary.policy.DenyExceptions = resolveItems(roles, p.policy.DenyExceptions)
			summary.access = summarize(*summary.policy, *p.definition)
		} else {
			summary.policy.DataMaskPolicyItems = resolveTransformItems(roles, p.policy.DataMaskPolicyItems)
			summary.policy.RowFilterPolicyItems = resolveTransformItems(roles, p.policy.RowFilterPolicyItems)
		}
	})
	return summary.policy, summary.access
}

// InheritEvaluators preserves the lazy summaries attached to individual live
// Ranger evaluators across deltas and across zones sharing a tag repository.
func (r *Repository) InheritEvaluators(resource, tag *Repository, changedResources, changedTags map[int64]bool) {
	for _, source := range []struct {
		repo    *Repository
		tag     bool
		changed map[int64]bool
	}{{resource, false, changedResources}, {tag, true, changedTags}} {
		if source.repo == nil {
			continue
		}
		for kind, policies := range r.policies {
			byID := make(map[int64]*compiledPolicy)
			for _, old := range source.repo.policies[kind] {
				if old.tag == source.tag && !source.changed[old.policy.ID] {
					byID[old.policy.ID] = old
				}
			}
			for i, current := range policies {
				if old := byID[current.policy.ID]; old != nil && current.tag == source.tag {
					policies[i] = old
				}
			}
		}
	}
}

func resolveItems(roles *model.RoleIndex, items []model.PolicyItem) []model.PolicyItem {
	items = slices.Clone(items)
	for i := range items {
		resolveItem(roles, &items[i])
	}
	return items
}

func resolveTransformItems(roles *model.RoleIndex, items []model.TransformItem) []model.TransformItem {
	items = slices.Clone(items)
	for i := range items {
		resolveItem(roles, &items[i].PolicyItem)
	}
	return items
}

func resolveItem(roles *model.RoleIndex, item *model.PolicyItem) {
	if len(item.Roles) == 0 {
		return
	}
	users, groups := roles.MembersForRoles(item.Roles)
	if len(users)+len(groups) != 0 {
		item.Users = append(users, item.Users...)
		item.Groups = append(groups, item.Groups...)
		slices.Sort(item.Users)
		slices.Sort(item.Groups)
		item.Users = slices.Compact(item.Users)
		item.Groups = slices.Compact(item.Groups)
	}
	item.Roles = nil
}
