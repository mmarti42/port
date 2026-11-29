package policystore

import "encoding/json"

func (v View) nextEnrichers(raw []byte) (enricherDefinitions, error) {
	raw, _, err := v.implicitUserOptions.prepare(raw, v.state != nil && v.state.addedUserEnricher)
	if err != nil {
		return enricherDefinitions{}, err
	}
	// Full repositories construct new retrievers; delta clones retain their
	// existing resource repository. Use the same packet classification for both.
	type definition struct{ ContextEnrichers []json.RawMessage }
	var header struct {
		ServiceDef  definition
		TagPolicies *struct {
			ServiceName string
			ServiceDef  *definition
		}
		PolicyDeltas  []struct{ Policy struct{ ServiceType string } }
		SecurityZones map[string]struct{ PolicyDeltas []json.RawMessage }
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return enricherDefinitions{}, err
	}
	resource := header.ServiceDef.ContextEnrichers
	t := header.TagPolicies
	isDelta := header.PolicyDeltas != nil
	for _, zone := range header.SecurityZones {
		isDelta = isDelta || zone.PolicyDeltas != nil
	}
	selectSources := func(resource, tag []json.RawMessage, implicit bool) (enricherDefinitions, error) {
		active, err := selectEnrichers(resource, tag, implicit, v.disableContextEnrichers)
		active.fullRepository = !isDelta
		return active, err
	}
	if isDelta && v.state != nil {
		installed := v.state.policySource
		resource = installed.ServiceDef.ContextEnrichers
		if old := installed.TagPolicies; old != nil {
			return selectSources(resource, old.ServiceDef.ContextEnrichers, true)
		}
		if t != nil && t.ServiceDef != nil {
			for _, change := range header.PolicyDeltas {
				if change.Policy.ServiceType == "tag" {
					return selectSources(resource, t.ServiceDef.ContextEnrichers, true)
				}
			}
		}
		return selectSources(resource, nil, !v.state.suppressImplicitTags)
	}
	if t == nil {
		return selectSources(resource, nil, !v.disableTagPolicies)
	}
	if v.disableTagPolicies || t.ServiceName == "" || t.ServiceDef == nil {
		return selectSources(resource, nil, false)
	}
	return selectSources(resource, t.ServiceDef.ContextEnrichers, true)
}
