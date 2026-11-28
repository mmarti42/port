package policystore

import (
	"fmt"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/resourceacl"
	"github.com/mmarti42/port/internal/securityzone"
	"github.com/mmarti42/port/internal/snapshot"
)

func compileACLRepositories(def model.ServiceDef, doc *snapshot.ServicePolicies, matcher *securityzone.Matcher) (map[string]*resourceacl.Repository, error) {
	repos := make(map[string]*resourceacl.Repository)
	for _, zone := range append([]string{""}, matcher.Names()...) {
		policies := doc.Policies
		if zone != "" {
			policies = doc.SecurityZones[zone].Policies
		}
		resource := make([]model.Policy, 0, len(policies))
		for _, p := range policies {
			resource = append(resource, p.Policy)
		}
		var tagDef *model.ServiceDef
		var tags []model.Policy
		if doc.TagPolicies != nil {
			tagDef = &doc.TagPolicies.ServiceDef.ServiceDef
			tagZone := ""
			if matcher.HasTagService(zone) {
				tagZone = zone
			}
			for _, p := range doc.TagPolicies.Policies {
				if p.ZoneName == tagZone {
					tags = append(tags, p.Policy)
				}
			}
		}
		var err error
		if repos[zone], err = resourceacl.New(def, resource, tagDef, tags); err != nil {
			return nil, fmt.Errorf("zone %q ACLs: %w", zone, err)
		}
	}
	return repos, nil
}

func (v View) GetResourceACLs(req model.AccessRequest) (resourceacl.ACLs, error) {
	if v.state == nil {
		return resourceacl.ACLs{}, ErrNotReady
	}
	req, err := v.prepare(req)
	if err != nil {
		return resourceacl.ACLs{}, err
	}
	zones, err := v.state.zones.matcher.ZonesForResourceAndChildren(req.Resource)
	if err != nil {
		return resourceacl.ACLs{}, err
	}
	zone := ""
	if len(zones) == 1 {
		zone = zones[0]
	}
	return v.state.acls[zone].GetResourceACLs(req, v.SupportsTransform(req.Resource, model.DataMask), v.SupportsTransform(req.Resource, model.RowFilter))
}
