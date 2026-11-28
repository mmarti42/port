package policystore

import "github.com/mmarti42/port/internal/model"

// The access entry point must also enforce disabled evaluation in applicable
// masks and filters. The same barrier protects direct typed entry points.
func (z *zoneRepositories) disabledEvalResult(r model.AccessRequest) (model.AccessResult, string, bool, error) {
	if !z.hasEvalRestrictions {
		return model.AccessResult{}, "", false, nil
	}
	selection, err := z.matcher.Plan(r)
	if err != nil {
		return model.AccessResult{}, "", false, err
	}
	r.ResourceZones = selection.Matched
	for _, name := range append(selection.Primary, selection.Fallback...) {
		if result, blocked, err := z.repositories[name].DisabledEvalResult(r, r.Tags); err != nil || blocked {
			return result, name, blocked, err
		}
		for _, kind := range []int{model.DataMask, model.RowFilter} {
			if result, blocked, err := z.transforms[name].DisabledEvalResult(r, kind, r.Tags); err != nil || blocked {
				return result, name, blocked, err
			}
		}
	}
	return model.AccessResult{}, "", false, nil
}
