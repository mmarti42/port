// Package policyevaluator ports RangerDefaultPolicyEvaluator and its access items.
package policyevaluator

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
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
	// EvalDisabled quarantines the whole policy while retaining its scope.
	EvalDisabled                                    bool
	EvalPotential                                   bool
	Priority                                        int
	Audit, HasDeny                                  bool
	id                                              int64
	version                                         *int64
	name                                            string
	order                                           int
	accessPerms                                     map[string]bool
	allPerms                                        bool
	candidates                                      items
	allReady                                        atomic.Bool
	denyAllElse                                     bool
	resources                                       []resourceSet
	evalResources                                   []resourceSet
	aclWildcards                                    []resourceSet
	schedules                                       []*validityschedule.Evaluator
	conditions                                      conditions
	allows, denies, allowExceptions, denyExceptions items
	evalItems                                       items
	evalAccess                                      []string
	evalProbes                                      []conditions
}

func Compile(p model.Policy, schema *ServiceSchema) (*RangerDefaultPolicyEvaluator, error) {
	if p.PolicyType != 0 {
		return nil, fmt.Errorf("expected ACCESS policy, got type %d", p.PolicyType)
	}
	return compilePolicy(p, schema, false)
}

func compilePolicy(p model.Policy, schema *ServiceSchema, forced bool) (*RangerDefaultPolicyEvaluator, error) {
	if p.ZoneName != "" {
		return nil, fmt.Errorf("zoned policies are unsupported")
	}
	blocked := policyUsesDisabledEval(p, schema)
	if forced {
		blocked = true
	}
	potential := policyHasEval(p, schema, UsesPotentialDisabledEval)
	if blocked {
		p = quarantineEvalPolicy(p)
	}
	e := &RangerDefaultPolicyEvaluator{
		EvalDisabled: blocked, EvalPotential: potential, evalAccess: schema.AccessTypes(),
		id: p.ID, version: copyVersion(p.Version), name: p.Name, Priority: p.PolicyPriority,
		Audit:   p.IsAuditEnabled == nil || *p.IsAuditEnabled,
		HasDeny: p.IsDenyAllElse || len(p.DenyPolicyItems) != 0, denyAllElse: p.IsDenyAllElse,
	}
	if potential && !blocked {
		var err error
		e.evalProbes, err = compileEvalProbes(p, schema)
		if err != nil {
			return nil, err
		}
	}
	e.initializeOrder(p, schema)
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
resourceSets:
	for _, fields := range append([]map[string]model.PolicyResource{p.Resources}, p.AdditionalResources...) {
		if err := validateHierarchy(schema, fields); err != nil {
			// A restored snapshot can retain a mask/filter policy after its
			// resource hierarchy was removed. Ranger leaves this individual
			// matcher inactive; other resource sets on the same policy remain usable.
			if p.PolicyType == model.DataMask || p.PolicyType == model.RowFilter {
				for name := range fields {
					if _, known := schema.resources[name]; !known {
						continue resourceSets
					}
				}
			}
			return nil, err
		}
		set := resourceSet{}
		setDynamic := false
		for name, resource := range fields {
			if blocked {
				set[name], err = compileQuarantinedResource(schema.resources[name], resource)
			} else {
				set[name], err = compileResource(schema.resources[name], resource)
			}
			if err != nil {
				return nil, fmt.Errorf("resource %s: %w", name, err)
			}
			if !set[name].any && slices.ContainsFunc(set[name].values, resourcePattern.dynamic) {
				setDynamic = true
			}
		}
		e.resources = append(e.resources, set)
		if blocked || potential {
			guard := resourceSet{}
			for name, resource := range fields {
				guard[name], err = compileQuarantinedResource(schema.resources[name], resource)
				if err != nil {
					return nil, err
				}
			}
			e.evalResources = append(e.evalResources, guard)
		}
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
	e.registerItems(e.allows, e.denies, e.allowExceptions, e.denyExceptions)
	e.evalItems = append(append(items{}, e.allows...), e.denies...)
	if (blocked || potential) && !schema.enableDeny {
		// The explicit restriction uses both base item lists. A standard
		// evaluator flag cannot turn its deny-item scope into an alternative grant.
		denyScope, err := compileItems(quarantineEvalPolicy(p).DenyPolicyItems, schema)
		if err != nil {
			return nil, err
		}
		e.evalItems = append(e.evalItems, denyScope...)
	}
	return e, nil
}

func (e *RangerDefaultPolicyEvaluator) registerItems(lists ...items) {
	for _, list := range lists {
		e.candidates = append(e.candidates, list...)
		for _, i := range list {
			for _, access := range i.accesses {
				if access.allowed {
					e.accessPerms[access.name] = true
				}
			}
		}
	}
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
	if e.EvalDisabled {
		matched, err := e.MatchesDisabledEval(r)
		if matched {
			return Deny, err
		}
		return NoMatch, err
	}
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

type itemAccess struct {
	name    string
	allowed bool
}
type item struct {
	accesses                       []itemAccess
	initialized                    atomic.Bool
	users, groups, roles           []string
	everyone, owner, delegateAdmin bool
	conditions                     conditions
}
type items []*item

func (i *item) accessIndex(name string) int {
	return slices.IndexFunc(i.accesses, func(a itemAccess) bool { return strings.EqualFold(a.name, name) })
}

func compileItems(raw []model.PolicyItem, s *ServiceSchema) (items, error) {
	var result items
	for _, it := range raw {
		c, err := compileConditions(it.Conditions, s)
		if err != nil {
			return nil, err
		}
		i := &item{
			users: slices.Clone(it.Users), groups: slices.Clone(it.Groups),
			roles: slices.Clone(it.Roles), conditions: c, owner: slices.Contains(it.Users, "{OWNER}"),
			everyone: slices.Contains(it.Groups, "public") || slices.Contains(it.Users, "{USER}"), delegateAdmin: it.DelegateAdmin,
		}
		for _, access := range it.Accesses {
			// A downloaded policy can still name a permission removed from
			// the current service definition. Ranger evaluates that grant when
			// requested explicitly; _any uses only the service's accessTypes.
			i.accesses = append(i.accesses, itemAccess{access.Type, access.IsAllowed == nil || *access.IsAllowed})
		}
		// RangerAbstractPolicyItemEvaluator expands in one pass over the
		// helper's map. A grant added earlier can imply another later in that pass.
		for _, key := range s.implyingAccessOrder {
			if idx := i.accessIndex(key); idx >= 0 {
				allowed := i.accesses[idx].allowed
				for _, grant := range s.grants[strings.ToLower(key)] {
					if n := i.accessIndex(grant); n < 0 {
						i.accesses = append(i.accesses, itemAccess{grant, allowed})
					} else if allowed {
						i.accesses[n].allowed = true
					}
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
		if r.AccessType == "_admin" {
			if i.delegateAdmin {
				return true, nil
			}
			continue
		}
		if !i.initialized.Load() {
			i.initialized.Store(true)
		}
		if slices.ContainsFunc(i.accesses, func(a itemAccess) bool { return a.allowed && strings.EqualFold(a.name, r.AccessType) }) {
			ok, err := i.conditions.match(r)
			if err != nil || ok {
				return ok, err
			}
		}
	}
	return false, nil
}

func (i *item) hasSubject(r model.AccessRequest) bool {
	return i.everyone || i.owner && r.Resource.OwnerUser != nil && *r.Resource.OwnerUser == r.User || slices.Contains(i.users, r.User) || intersects(i.groups, r.UserGroups) || intersects(i.roles, r.UserRoles)
}

// RangerOptimizedPolicyEvaluator bypasses its exact-case permission filter
// until every item has computed its implied grants. Individual item checks
// use equalsIgnoreCase. This difference affects repeated requests on the
// same engine; the atomic flags track the first actual visit to each item.
func (e *RangerDefaultPolicyEvaluator) HasMatchableItem(r model.AccessRequest, accesses []string) bool {
	if !e.allReady.Load() {
		for _, i := range e.candidates {
			if !i.initialized.Load() {
				return true
			}
		}
		e.allReady.Store(true)
	}
	if e.denyAllElse {
		return true
	}
	if !slices.ContainsFunc(e.candidates, func(i *item) bool { return i.hasSubject(r) }) {
		return false
	}
	return e.allPerms || r.IsAny() || e.accessPerms[r.AccessType] || slices.ContainsFunc(accesses, func(s string) bool { return e.accessPerms[s] }) ||
		r.AccessType == "_admin" && slices.ContainsFunc(e.candidates, func(i *item) bool { return i.delegateAdmin })
}
