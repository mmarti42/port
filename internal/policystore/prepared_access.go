package policystore

import "github.com/mmarti42/port/internal/model"

// PreparedAccess holds the effective identity and request context for one
// resource/permission in RangerAuthzPlugin.authorize. It belongs to one View.
type PreparedAccess struct {
	view    View
	request model.AccessRequest
}

func (v View) PrepareAccess(req model.AccessRequest) (PreparedAccess, error) {
	if v.state == nil {
		return PreparedAccess{}, ErrNotReady
	}
	prepared, err := v.prepare(req)
	if err != nil {
		return PreparedAccess{}, err
	}
	prepared.DisabledServiceScript, err = v.state.restrictedServiceSelector(prepared, false)
	if err != nil {
		return PreparedAccess{}, err
	}
	return PreparedAccess{view: v, request: prepared}, nil
}

// Next reproduces RangerAuthzPlugin's setContext(new HashMap<>(additionalInfo))
// on the existing request. The new permission or subresource has a fresh
// context, but the request retains the previous effective user, groups and roles.
func (p PreparedAccess) Next(req model.AccessRequest) (PreparedAccess, error) {
	req.User = p.request.User
	req.UserStringIdentity = p.request.UserStringIdentity
	req.UserGroups = p.request.UserGroups
	req.UserGroupsInSetOrder = p.request.UserGroupsInSetOrder
	req.NullUserGroup = p.request.NullUserGroup
	req.NullGroupAt = p.request.NullGroupAt
	return p.view.WithDelegatedRoles(p.request.UserRoles).PrepareAccess(req)
}
