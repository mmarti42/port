package policystore

import "encoding/json"

func (v View) nextEnrichers(raw []byte) (enricherDefinitions, error) {
	raw, _, err := v.implicitUserOptions.prepare(raw, v.state != nil && v.state.addedUserEnricher)
	if err != nil {
		return enricherDefinitions{}, err
	}
	resource, tag, implicit, err := v.sourceDefinitions(raw)
	if err != nil {
		return enricherDefinitions{}, err
	}
	return selectEnrichers(resource, tag, implicit, v.disableContextEnrichers)
}

// Inspect the definitions that the next live repository will use before the
// refresher contacts any retriever. Full loads and delta clones can differ.
func (v View) sourceDefinitions(policies []byte) (resource, tag []json.RawMessage, implicitTags bool, err error) {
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
	if err := json.Unmarshal(policies, &header); err != nil {
		return nil, nil, false, err
	}
	resource = header.ServiceDef.ContextEnrichers
	t := header.TagPolicies
	isDelta := header.PolicyDeltas != nil
	for _, zone := range header.SecurityZones {
		isDelta = isDelta || zone.PolicyDeltas != nil
	}
	if isDelta && v.state != nil {
		installed := v.state.policySource
		resource = installed.ServiceDef.ContextEnrichers
		if old := installed.TagPolicies; old != nil {
			return resource, old.ServiceDef.ContextEnrichers, true, nil
		}
		if t != nil && t.ServiceDef != nil {
			for _, change := range header.PolicyDeltas {
				if change.Policy.ServiceType == "tag" {
					return resource, t.ServiceDef.ContextEnrichers, true, nil
				}
			}
		}
		return resource, nil, !v.state.suppressImplicitTags, nil
	}
	if t == nil {
		return resource, nil, !v.disableTagPolicies, nil
	}
	if v.disableTagPolicies || t.ServiceName == "" || t.ServiceDef == nil {
		return resource, nil, false, nil
	}
	return resource, t.ServiceDef.ContextEnrichers, true, nil
}
