// Package authz implements the RangerEmbeddedAuthorizer wire contract for Greenplum.
package authz

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mmarti42/port/internal/jtext"
	"maps"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

type User struct {
	Name           string         `json:"name"`
	Groups         []string       `json:"groups,omitempty"`
	Roles          []string       `json:"roles,omitempty"`
	Attributes     map[string]any `json:"attributes,omitempty"`
	nullGroup      bool
	nullGroupAt    int
	nameSpecified  bool
	stringIdentity model.JavaStringIdentity
}

// HasGroups reports whether Java received a nonempty group set. Supplying a
// set with a null member also requires delegation in the PDP REST API.
func (u *User) HasGroups() bool { return u.nullGroup || len(u.Groups) > 0 }

func (u *User) UnmarshalJSON(data []byte) error {
	type wire User
	var decoded struct {
		wire
		Name       *jtext.String   `json:"name"`
		Roles      jtext.Names     `json:"roles"`
		Attributes json.RawMessage `json:"attributes"`
		Groups     []*jtext.String `json:"groups"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*u = User(decoded.wire)
	if decoded.Name != nil {
		u.Name, u.nameSpecified = string(*decoded.Name), true
	}
	u.Roles = decoded.Roles
	u.Groups, u.nullGroupAt = model.DecodeGroupNames(decoded.Groups)
	u.nullGroup = u.nullGroupAt >= 0
	var err error
	u.Attributes, err = model.JavaValueMap(decoded.Attributes, false)
	return err
}

func (u User) MarshalJSON() ([]byte, error) {
	type plain User
	var attrs json.RawMessage
	if len(u.Attributes) > 0 {
		b, err := model.MarshalJavaValue(u.Attributes)
		if err != nil {
			return nil, err
		}
		attrs = b
	}
	return json.Marshal(struct {
		plain
		Name       jtext.String    `json:"name"`
		Groups     jtext.Names     `json:"groups,omitempty"`
		Roles      jtext.Names     `json:"roles,omitempty"`
		Attributes json.RawMessage `json:"attributes,omitempty"`
	}{plain(u), jtext.String(u.Name), u.Groups, u.Roles, attrs})
}

type Resource struct {
	Name           string         `json:"name"`
	SubResources   []string       `json:"subResources,omitempty"`
	NameMatchScope string         `json:"nameMatchScope,omitempty"`
	Attributes     map[string]any `json:"attributes,omitempty"`
}

func (r *Resource) UnmarshalJSON(data []byte) error {
	type plain Resource
	var wire struct {
		Name     jtext.String `json:"name"`
		Children jtext.Names  `json:"subResources"`
		plain
		Attributes json.RawMessage `json:"attributes"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	attrs, err := model.JavaValueMap(wire.Attributes, false)
	if err != nil {
		return err
	}
	*r = Resource(wire.plain)
	r.Name, r.SubResources = string(wire.Name), wire.Children
	r.Attributes = attrs
	return nil
}

func (r Resource) MarshalJSON() ([]byte, error) {
	type plain Resource
	var attrs json.RawMessage
	if len(r.Attributes) > 0 {
		b, err := model.MarshalJavaValue(r.Attributes)
		if err != nil {
			return nil, err
		}
		attrs = b
	}
	return json.Marshal(struct {
		plain
		Name       jtext.String    `json:"name"`
		Children   jtext.Names     `json:"subResources,omitempty"`
		Attributes json.RawMessage `json:"attributes,omitempty"`
	}{plain(r), jtext.String(r.Name), r.SubResources, attrs})
}

type Access struct {
	Resource        *Resource `json:"resource"`
	Action          string    `json:"action,omitempty"`
	Permissions     []string  `json:"permissions"`
	actionSpecified bool
	jsonNull        bool
	stringIdentity  model.JavaStringIdentity
}

func (a *Access) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		*a = Access{jsonNull: true}
		return nil
	}
	type plain Access
	var wire struct {
		plain
		Action *jtext.String `json:"action"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*a = Access(wire.plain)
	if wire.Action != nil {
		a.Action = string(*wire.Action)
		a.actionSpecified = true
	}
	return nil
}

func (a Access) MarshalJSON() ([]byte, error) {
	type plain Access
	var action *jtext.String
	if a.actionSpecified || a.Action != "" {
		action = (*jtext.String)(&a.Action)
	}
	return json.Marshal(struct {
		plain
		Action *jtext.String `json:"action,omitempty"`
	}{plain(a), action})
}

type Context struct {
	ServiceName          string         `json:"serviceName,omitempty"`
	ServiceType          string         `json:"serviceType,omitempty"`
	AccessTime           int64          `json:"accessTime,omitempty"`
	ClientIPAddress      string         `json:"clientIpAddress,omitempty"`
	ForwardedIPAddresses []string       `json:"forwardedIpAddresses,omitempty"`
	AdditionalInfo       map[string]any `json:"additionalInfo,omitempty"`
	clientIPSpecified    bool
	httpContextStrings   bool
	nativeContextStrings map[string]model.JavaStringIdentity
}

// Ranger distinguishes an explicitly empty IP address from a missing one
// when selecting an address from the proxy chain.
func (ctx *Context) UnmarshalJSON(data []byte) error {
	type plain Context
	var decoded struct {
		plain
		IP        *jtext.String   `json:"clientIpAddress"`
		Forwarded jtext.Names     `json:"forwardedIpAddresses"`
		Info      json.RawMessage `json:"additionalInfo"`
		Time      *int64          `json:"accessTime"`
	}
	// The Java no-argument constructor supplies the time when the field is absent.
	created := time.Now().UnixMilli()
	decoded.Time = &created
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*ctx = Context(decoded.plain)
	ctx.ForwardedIPAddresses = []string(decoded.Forwarded)
	if decoded.Time != nil {
		ctx.AccessTime = *decoded.Time
	}
	info, err := model.JavaValueMap(decoded.Info, false)
	if err != nil {
		return err
	}
	ctx.AdditionalInfo = info
	if decoded.IP != nil {
		ctx.ClientIPAddress, ctx.clientIPSpecified = string(*decoded.IP), true
	}
	return nil
}

func (ctx *Context) accessMillis() int64 {
	// RangerAuthorizer.validateAccessContext supplies the current time after
	// Jackson has called the setter, including for explicit zero, null or negatives.
	if ctx.AccessTime <= 0 {
		return time.Now().UnixMilli()
	}
	return ctx.AccessTime
}

// AdditionalInfo can contain Java strings with unpaired UTF-16 surrogates.
// Use the same value codec as the other attribute-bearing embedded DTOs.
func (ctx Context) MarshalJSON() ([]byte, error) {
	type plain Context
	var info json.RawMessage
	if len(ctx.AdditionalInfo) != 0 {
		var err error
		info, err = model.MarshalJavaValue(ctx.AdditionalInfo)
		if err != nil {
			return nil, err
		}
	}
	return json.Marshal(struct {
		plain
		IP        *jtext.String   `json:"clientIpAddress,omitempty"`
		Forwarded jtext.Names     `json:"forwardedIpAddresses,omitempty"`
		Info      json.RawMessage `json:"additionalInfo,omitempty"`
	}{plain(ctx), jtext.OptionalString(ctx.ClientIPAddress, ctx.clientIPSpecified), jtext.Names(ctx.ForwardedIPAddresses), info})
}

type Request struct {
	RequestID string   `json:"requestId,omitempty"`
	User      *User    `json:"user"`
	Access    *Access  `json:"access"`
	Context   *Context `json:"context"`
}
type MultiRequest struct {
	RequestID string   `json:"requestId,omitempty"`
	User      *User    `json:"user"`
	Accesses  []Access `json:"accesses"`
	Context   *Context `json:"context"`
}
type PolicyInfo struct {
	ID      int64  `json:"id"`
	Version *int64 `json:"version,omitempty"`
}
type AccessResult struct {
	Decision string     `json:"decision"`
	Policy   PolicyInfo `json:"policy"`
	Reason   string     `json:"reason,omitempty"`
}
type DataMask struct {
	MaskType    string     `json:"maskType"`
	MaskedValue *string    `json:"maskedValue,omitempty"`
	Policy      PolicyInfo `json:"policy"`
}
type RowFilter struct {
	FilterExpr string     `json:"filterExpr"`
	Policy     PolicyInfo `json:"policy"`
}
type ResultInfo struct {
	Access    AccessResult `json:"access"`
	DataMask  *DataMask    `json:"dataMask,omitempty"`
	RowFilter *RowFilter   `json:"rowFilter,omitempty"`
}
type PermissionResult struct {
	Permission string `json:"permission,omitempty"`
	ResultInfo
	SubResources map[string]ResultInfo `json:"subResources,omitempty"`
}
type Result struct {
	RequestID   string                      `json:"requestId,omitempty"`
	Decision    string                      `json:"decision"`
	Reason      string                      `json:"reason,omitempty"`
	Permissions map[string]PermissionResult `json:"permissions"`
}
type MultiResult struct {
	RequestID string   `json:"requestId,omitempty"`
	Decision  string   `json:"decision"`
	Reason    string   `json:"reason,omitempty"`
	Accesses  []Result `json:"accesses"`
}

// Jackson deserializes these Set<String> fields into default HashSets.
// Iteration order is observable: the first subresource at a given decision
// priority provides the parent decision's policy ID, and the Java request
// retains the last subresource between permission evaluations.
func wireStringSet(values []string) []string {
	if len(values) < 2 {
		return values
	}
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	model.JavaHashMapOrder(result)
	return result
}

func validateContext(ctx *Context, service, defaultService string) error {
	if ctx == nil {
		return errors.New("AUTHZ-400-00-008: missing access context")
	}
	nameMissing, typeMissing := model.JavaBlank(ctx.ServiceName), model.JavaBlank(ctx.ServiceType)
	if nameMissing && typeMissing {
		return errors.New("AUTHZ-400-00-013: service name or service type is mandatory")
	}
	if typeMissing && ctx.ServiceName != service {
		return fmt.Errorf("E_AUTHZ--400-00-001: No service type found for service %s", ctx.ServiceName)
	}
	if nameMissing && (ctx.ServiceType != "greenplum" || defaultService == "") {
		// The release error interpolates the unresolved default service name.
		return errors.New("E_AUTHZ--400-00-002: No default service found for service type null")
	}
	name := ctx.ServiceName
	if nameMissing {
		name = defaultService
	}
	if name != service || (!typeMissing && ctx.ServiceType != "greenplum") {
		return fmt.Errorf("unknown Ranger service %q (%s)", name, ctx.ServiceType)
	}
	return nil
}

func validateAccess(access *Access) error {
	if access == nil || access.jsonNull {
		return errors.New("AUTHZ-400-00-004: missing access info")
	}
	if err := validateResource(access.Resource); err != nil {
		return err
	}
	if len(access.Permissions) == 0 {
		return errors.New("AUTHZ-400-00-012: permissions is empty. Nothing to authorize")
	}
	return nil
}

func validateResource(r *Resource) error {
	if r == nil {
		return errors.New("AUTHZ-400-00-005: missing resource info")
	}
	if r.Name == "" {
		return errors.New("AUTHZ-400-00-006: missing resource name")
	}
	switch r.NameMatchScope {
	case "", "SELF":
	case "SELF_OR_ANY_CHILD", "SELF_OR_ANY_DESCENDANT":
		if len(r.SubResources) > 0 {
			return fmt.Errorf("AUTHZ-400-00-007: invalid name match scope %s. For {1}, valid scopes are [{2}]", r.NameMatchScope)
		}
	default:
		return fmt.Errorf("invalid name match scope %q", r.NameMatchScope)
	}
	return nil
}

// Authorize runs all rights and subresources against the caller's pinned view.
// The REST caller must validate delegation before supplying groups or roles.
func Authorize(v policystore.View, service string, input Request) (Result, error) {
	v, finish := v.BeginAudit()
	defer finish()
	if input.User == nil || model.JavaBlank(input.User.Name) {
		return Result{}, errors.New("AUTHZ-400-00-003: missing user info")
	}
	if err := validateAccess(input.Access); err != nil {
		return Result{}, err
	}
	if err := validateContext(input.Context, service, v.DefaultService()); err != nil {
		return Result{}, err
	}
	at := input.Context.accessMillis()
	return authorize(v.WithDelegatedRoles(input.User.Roles), input.RequestID, input.User, *input.Access, input.Context, at)
}

func AuthorizeMulti(v policystore.View, service string, input MultiRequest) (MultiResult, error) {
	v, finish := v.BeginAudit()
	defer finish()
	if input.User == nil || model.JavaBlank(input.User.Name) {
		return MultiResult{}, errors.New("AUTHZ-400-00-003: missing user info")
	}
	if len(input.Accesses) == 0 {
		return MultiResult{}, errors.New("AUTHZ-400-00-004: missing access info")
	}
	for i := range input.Accesses {
		if err := validateAccess(&input.Accesses[i]); err != nil {
			return MultiResult{}, err
		}
	}
	if err := validateContext(input.Context, service, v.DefaultService()); err != nil {
		return MultiResult{}, err
	}
	at := input.Context.accessMillis()
	v = v.WithDelegatedRoles(input.User.Roles)
	out := MultiResult{RequestID: input.RequestID}
	for _, access := range input.Accesses {
		child, err := authorize(v, "", input.User, access, input.Context, at)
		if err != nil {
			return MultiResult{}, err
		}
		out.Accesses = append(out.Accesses, child)
		if out.Reason == "" {
			out.Reason = child.Reason
		}
		if out.Decision == "" {
			out.Decision = child.Decision
		} else if out.Decision != child.Decision {
			out.Decision = "PARTIAL"
		}
	}
	if out.Decision != "DENY" {
		out.Reason = ""
	}
	return out, nil
}

func authorize(v policystore.View, id string, user *User, access Access, ctx *Context, at int64) (Result, error) {
	resource, err := v.Resource(access.Resource.Name)
	if err != nil {
		return Result{}, err
	}
	if raw := access.Resource.Attributes["OWNER"]; raw != nil {
		owner := model.JavaValueString(raw)
		resource.OwnerUser = &owner
	}
	req := ctx.request(resource, time.UnixMilli(at))
	req.User, req.UserGroups, req.Action = user.Name, user.Groups, access.Action
	req.NullUserGroup = user.nullGroup
	req.NullGroupAt = user.nullGroupAt
	req.ActionSpecified = access.actionSpecified
	req.UserStringIdentity, req.ActionStringIdentity = user.stringIdentity, access.stringIdentity
	res := Result{RequestID: id, Decision: "ALLOW", Permissions: map[string]PermissionResult{}}
	subResources := wireStringSet(access.Resource.SubResources)
	prepare := v.PrepareAccess
	check := func(req model.AccessRequest) (ResultInfo, error) {
		prepared, err := prepare(req)
		if err != nil {
			return ResultInfo{}, err
		}
		prepare = prepared.Next
		return evaluate(v, prepared, req.Resource)
	}
	for _, permission := range wireStringSet(access.Permissions) {
		// RangerAuthzPlugin reuses the request, including its last subresource,
		// when it evaluates the next permission.
		req.AccessType = permission
		if req.AccessType == "" {
			req.AccessType = "_any"
		}
		info, err := check(req)
		if err != nil {
			return Result{}, err
		}
		p := PermissionResult{Permission: permission, ResultInfo: info}
		if len(subResources) > 0 {
			p.Access = AccessResult{}
			p.SubResources = make(map[string]ResultInfo)
			for _, name := range subResources {
				req.Resource = resource
				if !model.JavaBlank(name) {
					key, val, _ := strings.Cut(name, ":")
					req.Resource.Elements = maps.Clone(resource.Elements)
					req.Resource.Elements[key] = val
				}
				child, err := check(req)
				if err != nil {
					return Result{}, err
				}
				p.SubResources[name] = child
				if p.Access.Decision == "" || rank(child.Access.Decision) > rank(p.Access.Decision) ||
					(child.Access.Reason != "" && p.Access.Reason == "") {
					p.Access = child.Access
				}
			}
		}
		if p.Access.Decision == "DENY" {
			p.DataMask, p.RowFilter = nil, nil
			if res.Reason == "" {
				res.Reason = p.Access.Reason
			}
		}
		res.Permissions[permission] = p
		if rank(p.Access.Decision) > rank(res.Decision) {
			res.Decision = p.Access.Decision
		}
	}
	return res, nil
}

// request mirrors RangerAuthzPlugin.initializeRequest for both decisions and ACLs.
func (ctx *Context) request(resource model.AccessResource, at time.Time) model.AccessRequest {
	text := func(key string) string {
		if value := ctx.AdditionalInfo[key]; value != nil {
			return model.JavaValueString(value)
		}
		return ""
	}
	return model.AccessRequest{
		FromResourceTemplate: true, Resource: resource, AccessTime: &model.AccessTime{Time: at},
		ClientIPAddress: ctx.ClientIPAddress, ClientIPSpecified: ctx.clientIPSpecified,
		ForwardedIPAddresses: ctx.ForwardedIPAddresses,
		ClientType:           text("clientType"), ClusterName: text("clusterName"), ClusterType: text("clusterType"),
		ClusterNameSpecified: ctx.AdditionalInfo["clusterName"] != nil, ClusterTypeSpecified: ctx.AdditionalInfo["clusterType"] != nil,
		ClientTypeSpecified: ctx.AdditionalInfo["clientType"] != nil, RequestDataSpecified: ctx.AdditionalInfo["requestData"] != nil,
		RequestData: text("requestData"), Context: ctx.AdditionalInfo,
		ContextStringOrigins: ctx.contextStringOrigins(),
	}
}

func rank(s string) int {
	switch s {
	case "DENY":
		return 2
	case "NOT_DETERMINED":
		return 1
	}
	return 0
}

func accessResult(a model.AccessResult) AccessResult {
	d := "NOT_DETERMINED"
	if a.IsAccessDetermined {
		d = "DENY"
		if a.IsAllowed {
			d = "ALLOW"
		}
	}
	return AccessResult{Decision: d, Policy: PolicyInfo{a.PolicyID, a.PolicyVersion}, Reason: a.Reason}
}

func evaluate(v policystore.View, prepared policystore.PreparedAccess, resource model.AccessResource) (ResultInfo, error) {
	a, err := prepared.Evaluate()
	if err != nil {
		return ResultInfo{}, err
	}
	out := ResultInfo{Access: accessResult(a)}
	if a.Reason != "" {
		return out, nil
	}
	if v.SupportsTransform(resource, model.RowFilter) {
		t, err := prepared.EvaluateTransform(model.RowFilter)
		if err != nil {
			return ResultInfo{}, err
		}
		if t.Reason != "" {
			return ResultInfo{Access: accessResult(t.AccessResult)}, nil
		}
		if t.IsAccessDetermined && t.FilterExpr != nil && !model.JavaBlank(*t.FilterExpr) {
			out.RowFilter = &RowFilter{*t.FilterExpr, PolicyInfo{t.PolicyID, t.PolicyVersion}}
		}
	}
	if v.SupportsTransform(resource, model.DataMask) {
		t, err := prepared.EvaluateTransform(model.DataMask)
		if err != nil {
			return ResultInfo{}, err
		}
		if t.Reason != "" {
			return ResultInfo{Access: accessResult(t.AccessResult)}, nil
		}
		if t.IsAccessDetermined && t.MaskType != nil && !model.JavaBlank(*t.MaskType) {
			masked := t.MaskValue
			if masked != nil && *masked == "" {
				masked = nil
			} // Jackson NON_EMPTY
			out.DataMask = &DataMask{*t.MaskType, masked, PolicyInfo{t.PolicyID, t.PolicyVersion}}
		}
	}
	return out, nil
}
