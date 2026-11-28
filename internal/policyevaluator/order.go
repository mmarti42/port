package policyevaluator

import (
	"math"
	"strings"

	"github.com/mmarti42/port/internal/model"
)

// evaluationOrder mirrors RangerOptimizedPolicyEvaluator.computeEvalOrder. The
// order selects the reported policy ID when several policies grant an access.
func (e *RangerDefaultPolicyEvaluator) initializeOrder(p model.Policy, s *ServiceSchema) {
	resourceDiscount := 0
	for _, resource := range p.Resources {
		if len(resource.Values) == 0 {
			continue
		}
		discount := 0
		for _, value := range resource.Values {
			switch {
			case value == "*" || value == "":
				discount = 25
			case strings.Contains(value, "*"):
				discount = max(discount, 10)
			case strings.Contains(value, "?"):
				discount = max(discount, 5)
			}
		}
		if discount < 25 {
			if resource.IsExcludes {
				discount += 5
			}
			if resource.IsRecursive {
				discount += 5
			}
		}
		resourceDiscount += discount
	}
	users, groups, accesses := map[string]bool{}, map[string]bool{}, map[string]bool{}
	everyone := p.IsDenyAllElse
	conditionCount := len(p.Conditions)
	collect := func(item model.PolicyItem, conditionsEnabled bool) {
		for _, name := range item.Users {
			users[name] = true
			everyone = everyone || strings.EqualFold(name, "{USER}")
		}
		for _, name := range item.Groups {
			groups[name] = true
			everyone = everyone || strings.EqualFold(name, "public")
		}
		for _, access := range item.Accesses {
			if access.IsAllowed == nil || *access.IsAllowed {
				accesses[access.Type] = true
			}
		}
		if conditionsEnabled {
			conditionCount += len(item.Conditions)
		}
	}
	for index, list := range [][]model.PolicyItem{p.PolicyItems, p.DenyPolicyItems, p.AllowExceptions, p.DenyExceptions} {
		for _, item := range list {
			collect(item, index == 0 || s.enableDeny)
		}
	}
	// ACL evaluation sorts typed policies by this same score. Their items
	// contribute to RangerOptimizedPolicyEvaluator.preprocessPolicyItems.
	for _, list := range [][]model.TransformItem{p.DataMaskPolicyItems, p.RowFilterPolicyItems} {
		for _, item := range list {
			collect(item.PolicyItem, true)
		}
	}
	principalDiscount := min(25, len(users)+len(groups))
	if everyone {
		principalDiscount = 25
	}
	accessDiscount := 0
	// computeEvalOrder divides by serviceDef.getAccessTypes().size().
	// markerAccessTypes participate in implied grants but are a separate list.
	if len(s.accessOrder) > 0 {
		accessDiscount = int(math.Round(float64(25 * float32(len(accesses)) / float32(len(s.accessOrder)))))
	}
	if s.disableCustomConditions {
		conditionCount = 0
	}
	e.order = 10000 - min(100, resourceDiscount) - principalDiscount - accessDiscount - max(0, 25-5*conditionCount)
	e.accessPerms = accesses
	e.allPerms = true
	for _, name := range s.accessOrder {
		if !accesses[name] {
			e.allPerms = false
			break
		}
	}
}
