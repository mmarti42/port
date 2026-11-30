package policystore

import (
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/securityzone"
)

func (g *generation) restrictedServiceSelector(r model.AccessRequest, acl bool) (bool, error) {
	if r.DisabledServiceScript {
		return true, nil
	}
	if blocked, err := g.tagAudit.RestrictsTags(r, r.Tags, acl); blocked || err != nil {
		return blocked, err
	}
	return g.audit.RestrictsResource(r, acl)
}

// The access entry point must also enforce disabled evaluation in applicable
// masks and filters. The same barrier protects direct typed entry points.
func (z *zoneRepositories) disabledJavaScriptResult(r model.AccessRequest, selection securityzone.Selection) (model.AccessResult, string, bool, error) {
	if !z.hasJavaScriptRestrictions && !r.DisabledServiceScript && !selection.DisabledScript {
		return model.AccessResult{}, "", false, nil
	}
	r.ResourceZones = selection.Matched
	for _, name := range append(selection.Primary, selection.Fallback...) {
		if result, blocked, err := z.repositories[name].DisabledJavaScriptResult(r, r.Tags); err != nil || blocked {
			return result, name, blocked, err
		}
		for _, kind := range []int{model.DataMask, model.RowFilter} {
			if result, blocked, err := z.transforms[name].DisabledJavaScriptResult(r, kind, r.Tags); err != nil || blocked {
				return result, name, blocked, err
			}
		}
	}
	if r.DisabledServiceScript || selection.DisabledScript {
		zone := ""
		if len(selection.Primary) != 0 {
			zone = selection.Primary[0]
		}
		return model.AccessResult{IsAccessDetermined: true, IsAudited: true, PolicyID: -1, Reason: model.ErrJavaScriptDisabled.Error()}, zone, true, nil
	}
	return model.AccessResult{}, "", false, nil
}
