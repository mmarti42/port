package authz

import (
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/resourceacl"
)

type ResourcePermissionsRequest struct {
	RequestID string    `json:"requestId,omitempty"`
	Resource  *Resource `json:"resource"`
	Context   *Context  `json:"context"`
}

type PrincipalPermissions map[string]map[string]PermissionResult

type ResourcePermissions struct {
	Resource *Resource            `json:"resource"`
	Users    PrincipalPermissions `json:"users,omitempty"`
	Groups   PrincipalPermissions `json:"groups,omitempty"`
	Roles    PrincipalPermissions `json:"roles,omitempty"`
}

// GetResourcePermissions mirrors RangerAuthzPlugin.getResourcePermissions.
// The plugin looks up the named resource and echoes the entire descriptor.
func GetResourcePermissions(v policystore.View, service string, input ResourcePermissionsRequest) (ResourcePermissions, error) {
	if err := validateResource(input.Resource); err != nil {
		return ResourcePermissions{}, err
	}
	if err := validateContext(input.Context, service); err != nil {
		return ResourcePermissions{}, err
	}
	resource, err := v.Resource(input.Resource.Name)
	if err != nil {
		return ResourcePermissions{}, err
	}
	ctx := input.Context
	at := time.Now()
	if ctx.AccessTime > 0 {
		at = time.UnixMilli(ctx.AccessTime)
	}
	req := model.AccessRequest{FromResourceTemplate: true, Resource: resource, AccessTime: &model.AccessTime{Time: at}, ClientIPAddress: ctx.ClientIPAddress, ForwardedIPAddresses: ctx.ForwardedIPAddresses, Context: ctx.AdditionalInfo}
	acls, err := v.GetResourceACLs(req)
	if err != nil {
		return ResourcePermissions{}, err
	}
	return FromResourceACLs(input.Resource, acls), nil
}

// FromResourceACLs converts the raw engine result into the public embedded API.
func FromResourceACLs(resource *Resource, acls resourceacl.ACLs) ResourcePermissions {
	return ResourcePermissions{Resource: resource, Users: permissions(acls.Users), Groups: permissions(acls.Groups), Roles: permissions(acls.Roles)}
}

func permissions(acls resourceacl.PrincipalACLs) PrincipalPermissions {
	out := make(PrincipalPermissions, len(acls))
	for principal, raw := range acls {
		rights := make(map[string]PermissionResult, len(raw))
		for name, entry := range raw {
			decision := "NOT_DETERMINED"
			if entry.IsFinal {
				switch entry.Result {
				case resourceacl.Allowed:
					decision = "ALLOW"
				case resourceacl.Denied, resourceacl.Conditional:
					decision = "DENY"
				}
			}
			rights[name] = PermissionResult{Permission: name, ResultInfo: ResultInfo{Access: AccessResult{Decision: decision, Policy: PolicyInfo{ID: entry.PolicyID, Version: entry.PolicyVersion}}}}
		}
		if len(rights) > 0 {
			out[principal] = rights
		}
	}
	return out
}
