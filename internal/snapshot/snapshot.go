// Package snapshot loads full Ranger 2.9.0 ServicePolicies documents. Loading
// preserves transport data and does not evaluate policies, tags, or zones.
// The wire shape follows ServicePolicies.java at Apache commit
// 0aad6958efb0bd40b1fcac28a7cab2837e80e20e.
package snapshot

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mmarti42/port/internal/jtext"
	"io"
	"strings"

	"github.com/mmarti42/port/internal/model"
)

const AuditDefault = "audit-default"

// ErrPolicyDeltas identifies an incremental response, which a full-snapshot
// loader cannot apply without the previous snapshot. An empty, non-null delta
// list is also an incremental response in Ranger's wire format.
var ErrPolicyDeltas = errors.New("policyDeltas require incremental update handling")

// ServicePolicies corresponds to the full ServicePolicies response. Pointer
// scalars and Source preserve absent, null, and explicitly empty values.
type ServicePolicies struct {
	Source           `json:"-"`
	ServiceName      string                       `json:"serviceName"`
	ServiceID        *int64                       `json:"serviceId"`
	PolicyVersion    *int64                       `json:"policyVersion"`
	PolicyUpdateTime *Date                        `json:"policyUpdateTime"`
	ServiceDef       *ServiceDef                  `json:"serviceDef"`
	Policies         []Policy                     `json:"policies"`
	AuditMode        *string                      `json:"auditMode"`
	TagPolicies      *TagPolicies                 `json:"tagPolicies"`
	SecurityZones    map[string]*SecurityZoneInfo `json:"securityZones"`
	ServiceConfig    serviceConfig                `json:"serviceConfig"`
}

// TagPolicies is the separate tag-service policy bundle inside ServicePolicies.
type TagPolicies struct {
	Source           `json:"-"`
	ServiceName      string        `json:"serviceName"`
	ServiceID        *int64        `json:"serviceId"`
	PolicyVersion    *int64        `json:"policyVersion"`
	PolicyUpdateTime *Date         `json:"policyUpdateTime"`
	ServiceDef       *ServiceDef   `json:"serviceDef"`
	Policies         []Policy      `json:"policies"`
	AuditMode        *string       `json:"auditMode"`
	ServiceConfig    serviceConfig `json:"serviceConfig"`
}

// SecurityZoneInfo keeps zone resource selectors separate from policy resource
// objects. Each selector maps a resource name directly to a list of values.
type SecurityZoneInfo struct {
	Source                       `json:"-"`
	ZoneName                     string                `json:"zoneName"`
	Resources                    []map[string][]string `json:"resources"`
	Policies                     []Policy              `json:"policies"`
	ContainsAssociatedTagService *bool                 `json:"containsAssociatedTagService"`
}

// ServiceDef reuses the engine's typed resource model. Source retains the
// complete definition, including resource metadata, configs, mask definitions,
// and other fields that model.ServiceDef does not represent yet.
type ServiceDef struct {
	Source `json:"-"`
	model.ServiceDef
	ID      *int64  `json:"id"`
	Version *int64  `json:"version"`
	GUID    *string `json:"guid"`
}

// Policy retains the complete RangerPolicy document alongside the ACCESS
// fields represented by model.Policy. In particular, loading a masking or
// row-filter policy does not discard its policy items or compile it as ACCESS.
type Policy struct {
	Source `json:"-"`
	model.Policy
	Service     *string `json:"service"`
	ServiceType *string `json:"serviceType"`
	GUID        *string `json:"guid"`
}

// Load reads exactly one full snapshot. Trailing whitespace is allowed, while
// concatenated JSON documents and partial reads are errors.
func Load(reader io.Reader) (*ServicePolicies, error) {
	decoder := json.NewDecoder(reader)
	var result ServicePolicies
	if err := decoder.Decode(&result); err != nil {
		return nil, fmt.Errorf("load ServicePolicies: %w", err)
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("load ServicePolicies: unexpected second JSON document")
		}
		return nil, fmt.Errorf("load ServicePolicies trailing data: %w", err)
	}
	return &result, nil
}

func Parse(data []byte) (*ServicePolicies, error) {
	return Load(bytes.NewReader(data))
}

func (s *ServicePolicies) UnmarshalJSON(data []byte) error {
	type wire ServicePolicies
	var decoded wire
	source, err := decodeObject(data, &decoded)
	if err != nil {
		return err
	}
	if err := rejectDeltas(source); err != nil {
		return err
	}
	if strings.TrimSpace(decoded.ServiceName) == "" {
		return errors.New("serviceName must identify the snapshot service")
	}
	if decoded.ServiceDef == nil {
		return errors.New("serviceDef must be an object")
	}
	for name, zone := range decoded.SecurityZones {
		if zone == nil {
			return fmt.Errorf("securityZones[%q] must be an object", name)
		}
	}
	decoded.Source = source
	if source.Presence("auditMode") == Missing {
		mode := AuditDefault
		decoded.AuditMode = &mode
	}
	*s = ServicePolicies(decoded)
	return nil
}

func (t *TagPolicies) UnmarshalJSON(data []byte) error {
	type wire TagPolicies
	var decoded wire
	source, err := decodeObject(data, &decoded)
	if err != nil {
		return fmt.Errorf("tagPolicies: %w", err)
	}
	if err := rejectDeltas(source); err != nil {
		return fmt.Errorf("tagPolicies: %w", err)
	}
	decoded.Source = source
	if source.Presence("auditMode") == Missing {
		mode := AuditDefault
		decoded.AuditMode = &mode
	}
	*t = TagPolicies(decoded)
	return nil
}

func (z *SecurityZoneInfo) UnmarshalJSON(data []byte) error {
	type wire SecurityZoneInfo
	var wrapper struct {
		wire
		Selectors []map[string]jtext.Names `json:"resources"`
	}
	decoded := &wrapper.wire
	source, err := decodeObject(data, &wrapper)
	if err != nil {
		return fmt.Errorf("security zone: %w", err)
	}
	if err := rejectDeltas(source); err != nil {
		return fmt.Errorf("security zone %q: %w", decoded.ZoneName, err)
	}
	decoded.Source = source
	if wrapper.Selectors != nil {
		decoded.Resources = make([]map[string][]string, len(wrapper.Selectors))
		for i, selector := range wrapper.Selectors {
			values := make(map[string][]string, len(selector))
			for k, v := range selector {
				values[k] = v
			}
			decoded.Resources[i] = values
		}
	}
	*z = SecurityZoneInfo(*decoded)
	return nil
}

func (d *ServiceDef) UnmarshalJSON(data []byte) error {
	type wire ServiceDef
	var decoded wire
	source, err := decodeObject(data, &decoded)
	if err != nil {
		return fmt.Errorf("serviceDef: %w", err)
	}
	if strings.TrimSpace(decoded.Name) == "" {
		return errors.New("serviceDef.name must identify the service type")
	}
	decoded.Source = source
	*d = ServiceDef(decoded)
	return nil
}

func (p *Policy) UnmarshalJSON(data []byte) error {
	type wire Policy
	var decoded wire
	source, err := decodeObject(data, &decoded)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	decoded.Source = source
	*p = Policy(decoded)
	return nil
}

func rejectDeltas(source Source) error {
	if source.Presence("policyDeltas") == Present {
		return ErrPolicyDeltas
	}
	return nil
}
