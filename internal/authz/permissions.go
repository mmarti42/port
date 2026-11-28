package authz

import (
	"encoding/json"
	"github.com/mmarti42/port/internal/jtext"
	"time"

	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/resourceacl"
)

type ResourcePermissionsRequest struct {
	RequestID string    `json:"requestId,omitempty"`
	Resource  *Resource `json:"resource"`
	Context   *Context  `json:"context"`
}

type PrincipalPermissions map[string]map[string]PermissionResult

func (p PrincipalPermissions) MarshalJSON() ([]byte, error) {
	if p == nil {
		return []byte("null"), nil
	}
	fields := make(map[string]json.RawMessage, len(p))
	for key, v := range p {
		encoded, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		fields[key] = encoded
	}
	return jtext.ObjectKeys(fields)
}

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
	if err := validateContext(input.Context, service, v.DefaultService()); err != nil {
		return ResourcePermissions{}, err
	}
	resource, err := v.Resource(input.Resource.Name)
	if err != nil {
		return ResourcePermissions{}, err
	}
	ctx := input.Context
	at := time.UnixMilli(ctx.accessMillis())
	acls, err := v.GetResourceACLs(ctx.request(resource, at))
	if err != nil {
		return ResourcePermissions{}, err
	}
	return FromResourceACLs(input.Resource, acls), nil
}

// FromResourceACLs converts the raw engine result into the public embedded API.
func FromResourceACLs(resource *Resource, acls resourceacl.ACLs) ResourcePermissions {
	if resource != nil && len(resource.SubResources) > 1 {
		echo := *resource
		echo.SubResources = wireStringSet(resource.SubResources)
		resource = &echo
	}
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
			rights[name] = PermissionResult{Permission: name, ResultInfo: ResultInfo{Access: AccessResult{
				Decision: decision, Policy: PolicyInfo{ID: entry.PolicyID, Version: entry.PolicyVersion}, Reason: entry.Reason,
			}}}
		}
		if len(rights) > 0 {
			out[principal] = rights
		}
	}
	return out
}
