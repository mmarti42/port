// Package model defines the Ranger wire types used by the policy engine.
package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/rhino"
	"strconv"
	"time"
)

// ErrJavaScriptDisabled marks a policy or a service selector requiring JavaScript.
var ErrJavaScriptDisabled = errors.New("JavaScript execution is disabled")

// StringOptions holds the string-valued maps on RangerServiceDef. Both Ranger
// JSON readers coerce scalar values to text. Null selects the option's default.
type StringOptions map[string]string

func (o *StringOptions) UnmarshalJSON(data []byte) error {
	var values map[string]any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&values); err != nil {
		return err
	}
	var decoded StringOptions
	if values != nil {
		decoded = make(StringOptions, len(values))
	}
	for key, value := range values {
		switch v := value.(type) {
		case string:
			decoded[key] = v
		case bool:
			decoded[key] = strconv.FormatBool(v)
		case json.Number:
			decoded[key] = v.String()
		case nil:
			continue
		default:
			return fmt.Errorf("option %q must be a scalar", key)
		}
	}
	*o = decoded
	return nil
}

// ServiceDef corresponds to RangerServiceDef.
type ServiceDef struct {
	DataMaskDef       *TransformDef     `json:"dataMaskDef"`
	RowFilterDef      *TransformDef     `json:"rowFilterDef"`
	Name              string            `json:"name"`
	Resources         []ResourceDef     `json:"resources"`
	AccessTypes       []AccessTypeDef   `json:"accessTypes"`
	MarkerAccessTypes []AccessTypeDef   `json:"markerAccessTypes"`
	PolicyConditions  []ConditionDef    `json:"policyConditions"`
	ContextEnrichers  []json.RawMessage `json:"contextEnrichers"`
	Options           StringOptions     `json:"options"`

	// Local plugin configuration, copied into the compiled service schema.
	// The downloaded service definition cannot set this execution option.
	DisableCustomConditions bool                `json:"-"`
	RhinoLocale             rhino.MessageLocale `json:"-"`
}
type ResourceDef struct {
	Name                   string        `json:"name"`
	Parent                 string        `json:"parent"`
	Level                  int           `json:"level"`
	Mandatory              bool          `json:"mandatory"`
	RecursiveSupported     bool          `json:"recursiveSupported"`
	IsValidLeaf            *bool         `json:"isValidLeaf"`
	Matcher                string        `json:"matcher"`
	MatcherOptions         StringOptions `json:"matcherOptions"`
	AccessTypeRestrictions []string      `json:"accessTypeRestrictions"`
}
type AccessTypeDef struct {
	Name          string   `json:"name"`
	ImpliedGrants []string `json:"impliedGrants"`
}
type ConditionDef struct {
	Name             string        `json:"name"`
	Evaluator        string        `json:"evaluator"`
	EvaluatorOptions StringOptions `json:"evaluatorOptions"`
}

// Policy corresponds to RangerPolicy. Pointer fields preserve missing values.
type Policy struct {
	DataMaskPolicyItems  DataMaskItems               `json:"dataMaskPolicyItems"`
	RowFilterPolicyItems []TransformItem             `json:"rowFilterPolicyItems"`
	ID                   int64                       `json:"id"`
	Version              *int64                      `json:"version"`
	Name                 string                      `json:"name"`
	IsEnabled            *bool                       `json:"isEnabled"`
	IsAuditEnabled       *bool                       `json:"isAuditEnabled"`
	PolicyType           int                         `json:"policyType"`
	PolicyPriority       int                         `json:"policyPriority"`
	IsDenyAllElse        bool                        `json:"isDenyAllElse"`
	Resources            map[string]PolicyResource   `json:"resources"`
	AdditionalResources  []map[string]PolicyResource `json:"additionalResources"`
	Conditions           []Condition                 `json:"conditions"`
	PolicyItems          []PolicyItem                `json:"policyItems"`
	DenyPolicyItems      []PolicyItem                `json:"denyPolicyItems"`
	AllowExceptions      []PolicyItem                `json:"allowExceptions"`
	DenyExceptions       []PolicyItem                `json:"denyExceptions"`
	ValiditySchedules    []json.RawMessage           `json:"validitySchedules"`
	ZoneName             string                      `json:"zoneName"`
}
type PolicyResource struct {
	Values      jtext.Names `json:"values"`
	IsRecursive bool        `json:"isRecursive"`
	IsExcludes  bool        `json:"isExcludes"`
}
type PolicyItem struct {
	Accesses      []PolicyItemAccess `json:"accesses"`
	Users         jtext.Names        `json:"users"`
	Groups        jtext.Names        `json:"groups"`
	Roles         jtext.Names        `json:"roles"`
	Conditions    []Condition        `json:"conditions"`
	DelegateAdmin bool               `json:"delegateAdmin"`
}
type PolicyItemAccess struct {
	Type      string `json:"type"`
	IsAllowed *bool  `json:"isAllowed"`
}
type Condition struct {
	Type   string   `json:"type"`
	Values []string `json:"values"`
}
type AccessResource struct {
	Elements  map[string]string `json:"elements"`
	OwnerUser *string           `json:"ownerUser"`
}

// TagForEval is a RangerTagForEval selected by the resource tag enricher.
type TagForEval struct {
	auditFields        string
	HasValidityPeriods bool                       `json:"-"`
	Type               string                     `json:"type"`
	Attributes         map[string]string          `json:"attributes,omitempty"`
	Options            map[string]json.RawMessage `json:"options,omitempty"`
	MatchType          string                     `json:"matchType"`
}
type AccessRequest struct {
	DisabledServiceScript   bool               `json:"-"`
	SuperUser               bool               `json:"-"`
	FallbackSupported       bool               `json:"-"`
	ClientIPAddress         string             `json:"clientIPAddress,omitempty"`
	ClientIPSpecified       bool               `json:"-"`
	RemoteIPAddress         string             `json:"remoteIPAddress,omitempty"`
	RemoteIPSpecified       bool               `json:"-"`
	ClientType              string             `json:"clientType,omitempty"`
	ClientTypeSpecified     bool               `json:"-"`
	SessionID               string             `json:"sessionId,omitempty"`
	SessionIDSpecified      bool               `json:"-"`
	ClusterName             string             `json:"clusterName,omitempty"`
	ClusterType             string             `json:"clusterType,omitempty"`
	ClusterNameSpecified    bool               `json:"-"`
	ClusterTypeSpecified    bool               `json:"-"`
	ForwardedIPAddresses    []string           `json:"forwardedAddresses,omitempty"`
	Context                 map[string]any     `json:"context,omitempty"`
	UserStore               *RangerUserStore   `json:"-"`
	Action                  string             `json:"action,omitempty"`
	ActionSpecified         bool               `json:"-"`
	CurrentTag              *TagForEval        `json:"-"`
	Tags                    []TagForEval       `json:"-"`
	Resource                AccessResource     `json:"resource"`
	AccessTime              *AccessTime        `json:"accessTime,omitempty"`
	AccessType              string             `json:"accessType"`
	User                    string             `json:"user"`
	UserGroups              []string           `json:"userGroups"`
	NullUserGroup           bool               `json:"-"`
	NullGroupAt             int                `json:"-"`
	UserGroupsInSetOrder    bool               `json:"-"`
	UserRoles               []string           `json:"userRoles"`
	RequestData             string             `json:"requestData"`
	RequestDataSpecified    bool               `json:"-"`
	ResourceMatchingScope   string             `json:"resourceMatchingScope"`
	IsDescendantDenyIgnored *bool              `json:"isDescendantDenyIgnored"`
	ContextResource         string             `json:"-"`
	ResourceZones           []string           `json:"-"`
	FromResourceTemplate    bool               `json:"-"`
	ScriptAccessType        *string            `json:"-"`
	Preprocessed            bool               `json:"-"`
	UserStringIdentity      JavaStringIdentity `json:"-"`
	ActionStringIdentity    JavaStringIdentity `json:"-"`

	ContextStringOrigins *ContextStringOrigins `json:"-"`
}

// AccessTime accepts Ranger's TestPolicyEngine Gson timestamp and RFC3339.
type AccessTime struct{ time.Time }

// RangerIpMatcher distinguishes a missing address from a present empty string.
func (r AccessRequest) HasClientIP() bool { return r.ClientIPAddress != "" || r.ClientIPSpecified }

func (r *AccessRequest) UnmarshalJSON(data []byte) error {
	return r.decodeJSON(data, false)
}

// DecodeStrict rejects unknown fields in an offline authorization request.
// Ranger's test fixtures allow additional Java-only fields in ordinary decoding.
func (r *AccessRequest) DecodeStrict(data []byte) error { return r.decodeJSON(data, true) }

func (r *AccessRequest) decodeJSON(data []byte, strict bool) error {
	type wire AccessRequest
	var decoded struct {
		wire
		Resource      principalResourceWire `json:"resource"`
		Address       *jtext.String         `json:"clientIPAddress"`
		Remote        *jtext.String         `json:"remoteIPAddress"`
		Session       *jtext.String         `json:"sessionId"`
		Forwarded     jtext.Names           `json:"forwardedAddresses"`
		Cluster       *string               `json:"clusterName"`
		ClusterKind   *string               `json:"clusterType"`
		ContextValues json.RawMessage       `json:"context"`
		Principal     jtext.String          `json:"user"`
		Roles         jtext.Names           `json:"userRoles"`
		Groups        []*jtext.String       `json:"userGroups"`
		ClientKind    *string               `json:"clientType"`
		Action        *jtext.String         `json:"action"`
		RequestData   *string               `json:"requestData"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if strict {
		d.DisallowUnknownFields()
	}
	if err := d.Decode(&decoded); err != nil {
		return err
	}
	*r = AccessRequest(decoded.wire)
	r.ForwardedIPAddresses = []string(decoded.Forwarded)
	if decoded.Session != nil {
		r.SessionID, r.SessionIDSpecified = string(*decoded.Session), true
	}
	r.Resource = decoded.Resource.model()
	r.User, r.UserRoles = string(decoded.Principal), decoded.Roles
	r.UserGroups, r.NullGroupAt = DecodeGroupNames(decoded.Groups)
	r.NullUserGroup = r.NullGroupAt >= 0
	values, err := JavaValueMap(decoded.ContextValues, true)
	if err != nil {
		return err
	}
	r.Context = values
	if decoded.ClientKind != nil {
		r.ClientType = *decoded.ClientKind
		r.ClientTypeSpecified = true
	}
	if decoded.Action != nil {
		r.Action = string(*decoded.Action)
		r.ActionSpecified = true
	}
	if decoded.RequestData != nil {
		r.RequestData = *decoded.RequestData
		r.RequestDataSpecified = true
	}
	if decoded.Address != nil {
		r.ClientIPAddress = string(*decoded.Address)
		r.ClientIPSpecified = true
	}
	if decoded.Remote != nil {
		r.RemoteIPAddress = string(*decoded.Remote)
		r.RemoteIPSpecified = true
	}
	if decoded.Cluster != nil {
		r.ClusterName = *decoded.Cluster
		r.ClusterNameSpecified = true
	}
	if decoded.ClusterKind != nil {
		r.ClusterType = *decoded.ClusterKind
		r.ClusterTypeSpecified = true
	}
	return nil
}

func (t *AccessTime) UnmarshalJSON(raw []byte) error {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	for _, layout := range []string{time.RFC3339Nano, "20060102-15:04:05.000-0700"} {
		if at, err := time.Parse(layout, value); err == nil {
			t.Time = at
			return nil
		}
	}
	return fmt.Errorf("invalid Ranger accessTime %q", value)
}

func (r AccessRequest) IsAny() bool { return r.AccessType == "" || r.AccessType == "_any" }

func (r AccessRequest) IgnoreDescendantDeny() bool {
	return r.IsDescendantDenyIgnored == nil || *r.IsDescendantDenyIgnored
}

type AccessResult struct {
	IsAccessDetermined bool   `json:"isAccessDetermined"`
	IsAllowed          bool   `json:"isAllowed"`
	IsAudited          bool   `json:"isAudited"`
	PolicyID           int64  `json:"policyId"`
	PolicyVersion      *int64 `json:"policyVersion"`
	Reason             string `json:"reason,omitempty"`
}
