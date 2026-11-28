// Package policyevaluator ports RangerDefaultPolicyEvaluator and its access items.
package policyevaluator

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/validityschedule"
)

type Decision int

const (
	NoMatch Decision = iota
	Allow
	Deny
)

// RangerDefaultPolicyEvaluator compiles the resource sets, conditions and items of one policy.
type RangerDefaultPolicyEvaluator struct {
	Priority                                        int
	Audit, HasDeny                                  bool
	id                                              int64
	version                                         *int64
	name                                            string
	order                                           int
	denyAllElse                                     bool
	resources                                       []resourceSet
	aclWildcards                                    []resourceSet
	schedules                                       []*validityschedule.Evaluator
	conditions                                      conditions
	allows, denies, allowExceptions, denyExceptions items
}

func Compile(p model.Policy, schema *ServiceSchema) (*RangerDefaultPolicyEvaluator, error) {
	if p.PolicyType != 0 {
		return nil, fmt.Errorf("expected ACCESS policy, got type %d", p.PolicyType)
	}
	return compilePolicy(p, schema)
}

func compilePolicy(p model.Policy, schema *ServiceSchema) (*RangerDefaultPolicyEvaluator, error) {
	if p.ZoneName != "" {
		return nil, fmt.Errorf("zoned policies are unsupported")
	}
	e := &RangerDefaultPolicyEvaluator{
		id: p.ID, version: copyVersion(p.Version), name: p.Name, Priority: p.PolicyPriority,
		Audit:   p.IsAuditEnabled == nil || *p.IsAuditEnabled,
		HasDeny: p.IsDenyAllElse || len(p.DenyPolicyItems) != 0, denyAllElse: p.IsDenyAllElse,
		order: evaluationOrder(p, schema),
	}
	for _, raw := range p.ValiditySchedules {
		// A downloaded policy may have expired since the admin validated it.
		// Its omitted startTime remains an open lower bound at evaluation time.
		schedule, failures := validityschedule.Compile(raw, time.Local, time.Time{})
		if len(failures) > 0 {
			return nil, fmt.Errorf("invalid validity schedule: %w", errors.Join(failures...))
		}
		e.schedules = append(e.schedules, schedule)
	}
	var err error
	dynamic := false
	for _, fields := range append([]map[string]model.PolicyResource{p.Resources}, p.AdditionalResources...) {
		if err := validateHierarchy(schema, fields); err != nil {
			return nil, err
		}
		set := resourceSet{}
		setDynamic := false
		for name, resource := range fields {
			set[name], err = compileResource(schema.resources[name], resource)
			if err != nil {
				return nil, fmt.Errorf("resource %s: %w", name, err)
			}
			if !set[name].any && slices.ContainsFunc(set[name].values, resourcePattern.dynamic) {
				setDynamic = true
			}
		}
		e.resources = append(e.resources, set)
		var wildcard resourceSet
		if setDynamic {
			dynamic = true
			wildcard, err = compileWildcardResources(fields, schema)
			if err != nil {
				return nil, err
			}
		}
		e.aclWildcards = append(e.aclWildcards, wildcard)
	}
	// RangerOptimizedPolicyEvaluator's dynamic resource penalty.
	if dynamic {
		e.order += 20
	}
	if e.conditions, err = compileConditions(p.Conditions, schema); err != nil {
		return nil, err
	}
	if e.allows, err = compileItems(p.PolicyItems, schema); err != nil {
		return nil, err
	}
	if schema.enableDeny {
		if e.denies, err = compileItems(p.DenyPolicyItems, schema); err != nil {
			return nil, err
		}
		if e.allowExceptions, err = compileItems(p.AllowExceptions, schema); err != nil {
			return nil, err
		}
		if e.denyExceptions, err = compileItems(p.DenyExceptions, schema); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// IsApplicable is checked before the engine resolves priority, access or audit.
func (e *RangerDefaultPolicyEvaluator) IsApplicable(at time.Time) bool {
	return len(e.schedules) == 0 || slices.ContainsFunc(e.schedules, func(s *validityschedule.Evaluator) bool { return s.Applicable(at) })
}

func copyVersion(v *int64) *int64 {
	if v == nil {
		return nil
	}
	value := *v
	return &value
}

func (e *RangerDefaultPolicyEvaluator) Origin() (int64, *int64) {
	return e.id, copyVersion(e.version)
}

// Compare follows RangerPolicyEvaluator.PolicyEvalOrderComparator.
func Compare(a, b *RangerDefaultPolicyEvaluator) int {
	if a.Priority != b.Priority {
		return cmp.Compare(b.Priority, a.Priority)
	}
	if a.HasDeny != b.HasDeny {
		if a.HasDeny {
			return -1
		}
		return 1
	}
	if a.order != b.order {
		return cmp.Compare(a.order, b.order)
	}
	return model.CompareJavaStrings(a.name, b.name)
}

func (e *RangerDefaultPolicyEvaluator) ResourceMatch(r model.AccessRequest) (MatchType, error) {
	match := None
	for _, set := range e.resources {
		got, err := set.matchType(r)
		if err != nil {
			return None, err
		}
		match = max(match, got)
		if match == Self {
			break
		}
	}
	return match, nil
}

func (e *RangerDefaultPolicyEvaluator) Applies(r model.AccessRequest) (MatchType, error) {
	match, err := e.ResourceMatch(r)
	if err != nil {
		return None, err
	}
	if match == None || (match == Descendant && !r.IsAny() && r.ResourceMatchingScope != "SELF_OR_DESCENDANTS") {
		return None, nil
	}
	if ok, err := e.conditions.match(r); err != nil || !ok {
		return None, err
	}
	return match, nil
}

func (e *RangerDefaultPolicyEvaluator) Decide(r model.AccessRequest) (Decision, error) {
	for _, check := range []struct {
		decision     Decision
		base, except items
	}{{Deny, e.denies, e.denyExceptions}, {Allow, e.allows, e.allowExceptions}} {
		matched, err := check.base.match(r)
		if err != nil {
			return NoMatch, err
		}
		if matched {
			exempt, err := check.except.match(r)
			if err != nil {
				return NoMatch, err
			}
			if !exempt {
				return check.decision, nil
			}
		}
	}
	if e.denyAllElse {
		return Deny, nil
	}
	return NoMatch, nil
}

type item struct {
	accesses                       map[string]bool
	users, groups, roles           []string
	everyone, owner, delegateAdmin bool
	conditions                     conditions
}
type items []item

func compileItems(raw []model.PolicyItem, s *ServiceSchema) (items, error) {
	var result items
	for _, it := range raw {
		c, err := compileConditions(it.Conditions, s)
		if err != nil {
			return nil, err
		}
		i := item{
			accesses: map[string]bool{}, users: slices.Clone(it.Users), groups: slices.Clone(it.Groups),
			roles: slices.Clone(it.Roles), conditions: c, owner: slices.Contains(it.Users, "{OWNER}"),
			everyone: slices.Contains(it.Groups, "public") || slices.Contains(it.Users, "{USER}"), delegateAdmin: it.DelegateAdmin,
		}
		for _, access := range it.Accesses {
			name := strings.ToLower(access.Type)
			_, ok := s.grants[name]
			if !ok {
				return nil, fmt.Errorf("unknown policy access %q", name)
			}
			if access.IsAllowed == nil || *access.IsAllowed {
				i.accesses[name] = true
			}
		}
		// RangerAbstractPolicyItemEvaluator expands in one pass over the
		// helper's map. A grant added earlier can imply another later in that pass.
		for _, key := range s.implyingAccessOrder {
			name := strings.ToLower(key)
			if i.accesses[name] {
				for _, grant := range s.grants[name] {
					i.accesses[strings.ToLower(grant)] = true
				}
			}
		}
		result = append(result, i)
	}
	return result, nil
}

func intersects(a, b []string) bool {
	for _, v := range a {
		if slices.Contains(b, v) {
			return true
		}
	}
	return false
}

func (items items) match(r model.AccessRequest) (bool, error) {
	for _, i := range items {
		if !i.hasSubject(r) {
			continue
		}
		// RangerDefaultPolicyItemEvaluator checks only delegateAdmin after the
		// subject match for the reserved administration access.
		if r.AccessType == "_admin" && i.delegateAdmin {
			return true, nil
		}
		if i.accesses[r.AccessType] {
			ok, err := i.conditions.match(r)
			if err != nil || ok {
				return ok, err
			}
		}
	}
	return false, nil
}

func (i item) hasSubject(r model.AccessRequest) bool {
	return i.everyone || i.owner && r.Resource.OwnerUser != nil && *r.Resource.OwnerUser == r.User || slices.Contains(i.users, r.User) || intersects(i.groups, r.UserGroups) || intersects(i.roles, r.UserRoles)
}

// HasMatchableItem checks the principal and access aggregates used by
// RangerOptimizedPolicyEvaluator before deriving an ignore-if-not-denied grant.
func (e *RangerDefaultPolicyEvaluator) HasMatchableItem(r model.AccessRequest, accesses []string) bool {
	if e.denyAllElse {
		return true
	}
	return matchesAggregates(r, accesses, e.allows, e.denies, e.allowExceptions, e.denyExceptions)
}

func matchesAggregates(r model.AccessRequest, accesses []string, lists ...items) bool {
	principal, operation := false, r.IsAny()
	for _, list := range lists {
		for _, i := range list {
			principal = principal || i.hasSubject(r)
			operation = operation || i.accesses[r.AccessType] || r.AccessType == "_admin" && i.delegateAdmin || slices.ContainsFunc(accesses, func(s string) bool { return i.accesses[s] })
			if principal && operation {
				return true
			}
		}
	}
	return false
}
