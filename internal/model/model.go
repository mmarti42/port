// Package model defines the Ranger wire types used by the policy engine.
package model

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

// StringOptions accepts the boolean and string option encodings used by Ranger.
type StringOptions map[string]string

func (o *StringOptions) UnmarshalJSON(data []byte) error {
	var values map[string]json.RawMessage
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	var decoded StringOptions
	if values != nil {
		decoded = make(StringOptions, len(values))
	}
	for key, raw := range values {
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			return err
		}
		switch v := value.(type) {
		case string:
			decoded[key] = v
		case bool:
			decoded[key] = strconv.FormatBool(v)
		default:
			return fmt.Errorf("option %q must be a string or boolean", key)
		}
	}
	*o = decoded
	return nil
}

// ServiceDef corresponds to RangerServiceDef.
type ServiceDef struct {
	DataMaskDef      *TransformDef     `json:"dataMaskDef"`
	RowFilterDef     *TransformDef     `json:"rowFilterDef"`
	Name             string            `json:"name"`
	Resources        []ResourceDef     `json:"resources"`
	AccessTypes      []AccessTypeDef   `json:"accessTypes"`
	PolicyConditions []ConditionDef    `json:"policyConditions"`
	ContextEnrichers []json.RawMessage `json:"contextEnrichers"`
	Options          StringOptions     `json:"options"`
}
type ResourceDef struct {
	Name                   string        `json:"name"`
	Parent                 string        `json:"parent"`
	Level                  int           `json:"level"`
	Mandatory              bool          `json:"mandatory"`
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
	DataMaskPolicyItems  []TransformItem             `json:"dataMaskPolicyItems"`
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
	Values      []string `json:"values"`
	IsRecursive bool     `json:"isRecursive"`
	IsExcludes  bool     `json:"isExcludes"`
}
type PolicyItem struct {
	Accesses      []PolicyItemAccess `json:"accesses"`
	Users         []string           `json:"users"`
	Groups        []string           `json:"groups"`
	Roles         []string           `json:"roles"`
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
	HasValidityPeriods bool                       `json:"-"`
	Type               string                     `json:"type"`
	Attributes         map[string]string          `json:"attributes,omitempty"`
	Options            map[string]json.RawMessage `json:"options,omitempty"`
	MatchType          string                     `json:"matchType"`
}
type AccessRequest struct {
	ClientIPAddress         string           `json:"clientIPAddress,omitempty"`
	RemoteIPAddress         string           `json:"remoteIPAddress,omitempty"`
	ClientType              string           `json:"clientType,omitempty"`
	SessionID               string           `json:"sessionId,omitempty"`
	ClusterName             string           `json:"clusterName,omitempty"`
	ForwardedIPAddresses    []string         `json:"forwardedAddresses,omitempty"`
	Context                 map[string]any   `json:"context,omitempty"`
	UserStore               *RangerUserStore `json:"-"`
	Action                  string           `json:"action,omitempty"`
	CurrentTag              *TagForEval      `json:"-"`
	Tags                    []TagForEval     `json:"-"`
	Resource                AccessResource   `json:"resource"`
	AccessTime              *AccessTime      `json:"accessTime,omitempty"`
	AccessType              string           `json:"accessType"`
	User                    string           `json:"user"`
	UserGroups              []string         `json:"userGroups"`
	UserRoles               []string         `json:"userRoles"`
	RequestData             string           `json:"requestData"`
	ResourceMatchingScope   string           `json:"resourceMatchingScope"`
	IsDescendantDenyIgnored *bool            `json:"isDescendantDenyIgnored"`
}

// AccessTime accepts Ranger's TestPolicyEngine Gson timestamp and RFC3339.
type AccessTime struct{ time.Time }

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
}
