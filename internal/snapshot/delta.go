package snapshot

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// ApplyPolicyDelta combines an Admin delta header with the installed full
// resource, tag and zone repositories, retaining unmodelled policy fields.
// The result is a full ServicePolicies document suitable for installation and cache.
func ApplyPolicyDelta(base *ServicePolicies, raw []byte) ([]byte, error) {
	return applyPolicyDelta(base, raw, nil)
}

// PolicyChanges identifies evaluator replacements by repository. Even an
// UPDATE that repeats the installed policy and version creates a new evaluator.
type PolicyChanges struct {
	Resources                         map[string]map[int64]bool
	Tags                              map[int64]bool
	CreatedTags                       []Policy
	cacheAuditMode, cacheTagAuditMode json.RawMessage
}

// CacheDocument reproduces the header of ServicePolicies.applyDelta. Its
// default repository receives the mode in the download after a restart, while
// the live delta clone keeps its previously installed audit mode. The Java
// cache also reconstructs each SecurityZoneInfo from its name, resources and
// policies, and copies the tag service header without serviceConfig.
func (c *PolicyChanges) CacheDocument(full *ServicePolicies) ([]byte, error) {
	header := maps.Clone(full.fields)
	assign := func(object map[string]json.RawMessage, key string, value json.RawMessage) {
		if value == nil {
			delete(object, key)
		} else {
			object[key] = value
		}
	}
	assign(header, "auditMode", c.cacheAuditMode)
	if raw := header["tagPolicies"]; full.TagPolicies != nil && len(raw) != 0 && !bytes.Equal(raw, []byte("null")) {
		tag := maps.Clone(full.TagPolicies.fields)
		assign(tag, "auditMode", c.cacheTagAuditMode)
		delete(tag, "serviceConfig")
		encoded, err := json.Marshal(tag)
		if err != nil {
			return nil, err
		}
		header["tagPolicies"] = encoded
	}
	if len(full.SecurityZones) > 0 {
		zones := make(map[string]map[string]json.RawMessage, len(full.SecurityZones))
		for name, zone := range full.SecurityZones {
			zones[name] = map[string]json.RawMessage{"zoneName": zone.Field("zoneName"), "resources": zone.Field("resources"), "policies": zone.Field("policies")}
		}
		encoded, err := json.Marshal(zones)
		if err != nil {
			return nil, err
		}
		header["securityZones"] = encoded
	}
	return json.Marshal(header)
}

func ApplyPolicyDeltaWithChanges(base *ServicePolicies, raw []byte) ([]byte, *PolicyChanges, error) {
	changes := &PolicyChanges{Resources: make(map[string]map[int64]bool), Tags: make(map[int64]bool)}
	full, err := applyPolicyDelta(base, raw, changes)
	if err != nil {
		return nil, nil, err
	}
	return full, changes, nil
}

func (c *PolicyChanges) record(zone string, deltas []policyChange) {
	if c == nil {
		return
	}
	for _, delta := range deltas {
		if *delta.Policy.ServiceType == "tag" {
			c.Tags[delta.Policy.ID] = true
			if *delta.ChangeType == 0 {
				c.CreatedTags = append(c.CreatedTags, *delta.Policy)
			}
		} else {
			if c.Resources[zone] == nil {
				c.Resources[zone] = make(map[int64]bool)
			}
			c.Resources[zone][delta.Policy.ID] = true
		}
	}
}

func applyPolicyDelta(base *ServicePolicies, raw []byte, touched *PolicyChanges) ([]byte, error) {
	if base == nil || base.ServiceDef == nil {
		return nil, errors.New("policy delta requires an installed generation")
	}
	var header map[string]json.RawMessage
	var doc struct {
		ServiceName   string
		ServiceID     *int64
		ServiceDef    struct{ Name string }
		PolicyVersion *int64
		PolicyDeltas  []policyChange
		TagPolicies   map[string]json.RawMessage
		SecurityZones map[string]map[string]json.RawMessage
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, err
	}
	if doc.ServiceName != base.ServiceName || doc.ServiceDef.Name != base.ServiceDef.Name || doc.PolicyVersion == nil || base.PolicyVersion == nil || *doc.PolicyVersion <= *base.PolicyVersion {
		return nil, errors.New("policy delta has a different service or does not advance the base version")
	}
	if base.ServiceID != nil && doc.ServiceID != nil && *base.ServiceID != *doc.ServiceID {
		return nil, errors.New("policy delta belongs to a different service ID")
	}
	if full := header["policies"]; len(full) > 0 && !bytes.Equal(full, []byte("null")) {
		return nil, errors.New("mixed full policies and deltas")
	}
	// RangerPolicyRepository's delta copy constructor retains its current
	// auditModeEnum. A full snapshot constructs a new repository and sets it.
	if touched != nil {
		touched.cacheAuditMode = header["auditMode"]
		touched.cacheTagAuditMode = doc.TagPolicies["auditMode"]
	}
	retainAuditMode(header, base.AuditMode)
	for _, change := range doc.PolicyDeltas {
		if change.Policy == nil || change.Policy.ServiceType == nil || (*change.Policy.ServiceType != "tag" && *change.Policy.ServiceType != doc.ServiceDef.Name) {
			return nil, errors.New("unexpected service type in policy delta")
		}
		if *change.Policy.ServiceType == "tag" && doc.TagPolicies == nil {
			return nil, errors.New("tag policy change without a tag repository header")
		}
	}
	var err error
	header["policies"], err = changePolicies(base.Policies, doc.PolicyDeltas, doc.ServiceDef.Name)
	if err != nil {
		return nil, err
	}
	touched.record("", doc.PolicyDeltas)
	delete(header, "policyDeltas")
	if tag := doc.TagPolicies; tag != nil {
		if data := tag["policyDeltas"]; len(data) > 0 && !bytes.Equal(data, []byte("null")) {
			return nil, errors.New("nested tag repository delta requires a full download")
		}
		var meta struct{ Name string }
		if err := json.Unmarshal(tag["serviceDef"], &meta); err != nil {
			return nil, err
		}
		if meta.Name != "tag" {
			return nil, errors.New("invalid tag repository in policy delta")
		}
		var prev []Policy
		if base.TagPolicies != nil {
			var identity struct {
				ServiceID   *int64
				ServiceName string
			}
			if len(tag["serviceId"]) != 0 {
				if err := json.Unmarshal(tag["serviceId"], &identity.ServiceID); err != nil {
					return nil, err
				}
			}
			if err := json.Unmarshal(tag["serviceName"], &identity.ServiceName); err != nil {
				return nil, err
			}
			if identity.ServiceName != base.TagPolicies.ServiceName || (identity.ServiceID != nil && base.TagPolicies.ServiceID != nil && *identity.ServiceID != *base.TagPolicies.ServiceID) {
				return nil, errors.New("tag policy delta belongs to a different tag service")
			}
			retainAuditMode(tag, base.TagPolicies.AuditMode)
			prev = base.TagPolicies.Policies
		}
		tag["policies"], err = changePolicies(prev, doc.PolicyDeltas, meta.Name)
		if err != nil {
			return nil, err
		}
		delete(tag, "policyDeltas")
		header["tagPolicies"], err = json.Marshal(tag)
		if err != nil {
			return nil, err
		}
	}
	for name, zone := range doc.SecurityZones {
		if zone == nil {
			return nil, fmt.Errorf("empty zone %q", name)
		}
		if data := zone["policies"]; len(data) > 0 && !bytes.Equal(data, []byte("null")) && !bytes.Equal(bytes.TrimSpace(data), []byte("[]")) {
			return nil, fmt.Errorf("mixed zone %q policies and deltas", name)
		}
		var changes []policyChange
		if data := zone["policyDeltas"]; data != nil {
			if err := json.Unmarshal(data, &changes); err != nil {
				return nil, err
			}
		}
		for _, change := range changes {
			if change.Policy == nil || change.Policy.ServiceType == nil || *change.Policy.ServiceType != doc.ServiceDef.Name {
				return nil, fmt.Errorf("invalid change for zone %q", name)
			}
		}
		var prev []Policy
		if old := base.SecurityZones[name]; old != nil {
			prev = old.Policies
		}
		zone["policies"], err = changePolicies(prev, changes, doc.ServiceDef.Name)
		if err != nil {
			return nil, err
		}
		touched.record(name, changes)
		zone["zoneName"], _ = json.Marshal(name)
		delete(zone, "policyDeltas")
	}
	if doc.SecurityZones != nil {
		header["securityZones"], err = json.Marshal(doc.SecurityZones)
		if err != nil {
			return nil, err
		}
	}
	return json.Marshal(header)
}

func retainAuditMode(header map[string]json.RawMessage, mode *string) {
	if mode == nil {
		delete(header, "auditMode")
	} else {
		header["auditMode"], _ = json.Marshal(*mode)
	}
}

type policyChange struct {
	ChangeType *int
	Policy     *Policy
}

func changePolicies(base []Policy, changes []policyChange, serviceType string) (json.RawMessage, error) {
	var policies []json.RawMessage
	if len(changes) == 0 {
		for _, old := range base {
			policies = append(policies, old.OriginalJSON())
		}
	} else {
		byID := make(map[int64]Policy, len(base))
		for _, old := range base {
			byID[old.ID] = old
		}
		for _, d := range changes {
			if d.ChangeType == nil || *d.ChangeType < 0 || *d.ChangeType > 2 || d.Policy == nil || d.Policy.Presence("id") != Present || d.Policy.ServiceType == nil || d.Policy.PolicyType < 0 || d.Policy.PolicyType > 2 {
				return nil, errors.New("invalid Ranger policy delta, full download required")
			}
			if *d.Policy.ServiceType != serviceType {
				continue
			}
			if *d.ChangeType == 2 {
				delete(byID, d.Policy.ID)
			} else {
				byID[d.Policy.ID] = *d.Policy
			}
		}
		ordered := make([]Policy, 0, len(byID))
		for _, p := range byID {
			ordered = append(ordered, p)
		}
		slices.SortFunc(ordered, func(a, b Policy) int { return cmp.Compare(a.ID, b.ID) })
		for _, p := range ordered {
			policies = append(policies, p.OriginalJSON())
		}
	}
	if policies == nil {
		policies = []json.RawMessage{}
	}
	return json.Marshal(policies)
}
