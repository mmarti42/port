package policystore

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sync"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/requestprocessor"
)

type implicitUserOptions struct{ conditional, forced bool }

func (o Options) implicitUserOptions() implicitUserOptions {
	return implicitUserOptions{o.EnableImplicitUserStoreEnricher, o.UseRangerGroups || o.ConvertEmailToUsername}
}

// prepare reproduces the mutation in RangerBasePlugin.setPolicies, before it chooses
// a full repository or a delta clone. The raw cache sees the new declaration even
// when the live delta clone retains the old repository and its old context enrichers.
func (opts implicitUserOptions) prepare(raw []byte, previous bool) ([]byte, bool, error) {
	if raw == nil || (!opts.conditional && !opts.forced) {
		return raw, previous, nil
	}
	var packet map[string]json.RawMessage
	if err := json.Unmarshal(raw, &packet); err != nil {
		return nil, previous, err
	}
	var def map[string]json.RawMessage
	if data := packet["serviceDef"]; len(data) > 0 {
		if err := json.Unmarshal(data, &def); err != nil {
			return nil, previous, err
		}
	}
	if def == nil {
		return raw, previous, nil
	}
	var entries []json.RawMessage
	if data := def["contextEnrichers"]; len(data) > 0 {
		if err := json.Unmarshal(data, &entries); err != nil {
			return nil, previous, err
		}
	}
	var ids []*int64
	for _, entry := range entries {
		var decl struct {
			ItemID   *int64
			Enricher string
		}
		if err := json.Unmarshal(entry, &decl); err != nil {
			return nil, previous, err
		}
		if decl.Enricher == userEnricherClass {
			return raw, previous, nil
		}
		ids = append(ids, decl.ItemID)
	}
	needed := opts.forced
	if !needed {
		var policies attributePacket
		if err := json.Unmarshal(raw, &policies); err != nil {
			return nil, previous, err
		}
		needed = previous && policies.hasDeltas()
		if !needed {
			var err error
			needed, err = policies.referencesAttributes()
			if err != nil {
				return nil, previous, err
			}
		}
	}
	if !needed {
		return raw, false, nil
	}
	id := int64(len(entries) + 1)
	for _, v := range ids {
		if v == nil {
			return nil, previous, fmt.Errorf("context enricher lacks itemId while adding the implicit user-store enricher")
		}
		if *v >= id {
			id = *v + 1
		}
	}
	entry, err := json.Marshal(map[string]any{
		"itemId": id, "name": "userStoreEnricher", "enricher": userEnricherClass,
		"enricherOptions": map[string]string{"userStoreRetrieverClassName": "org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever", "userStoreRefresherPollingInterval": "60000"},
	})
	if err != nil {
		return nil, previous, err
	}
	def["contextEnrichers"], err = json.Marshal(append(entries, entry))
	if err != nil {
		return nil, previous, err
	}
	packet["serviceDef"], err = json.Marshal(def)
	if err != nil {
		return nil, previous, err
	}
	out, err := json.Marshal(packet)
	return out, true, err
}

// These identifiers and Java word-boundary semantics are the two patterns in
// RangerRequestScriptEvaluator.get{User,Group}AttributesPattern. Even a quoted
// word can activate an enricher; the JavaScript evaluator is not called here.
var attributeDetector = sync.OnceValues(func() (*requestprocessor.JavaPattern, error) {
	return requestprocessor.CompileJavaPattern(`\b(?:USER|GET_USER_ATTR|GET_USER_ATTR_Q|GET_USER_ATTR_NAMES|GET_USER_ATTR_NAMES_Q|USER_ATTR_NAMES_CSV|USER_ATTR_NAMES_Q_CSV|HAS_USER_ATTR|userAttr|userAttrQ|userAttrNames|userAttrNamesQ|userAttrNamesCsv|userAttrNamesCsvQ|hasUserAttr|UG|UGA|GET_UG_ATTR|GET_UG_ATTR_Q|GET_UG_ATTR_CSV|GET_UG_ATTR_Q_CSV|GET_UG_ATTR_NAMES|GET_UG_ATTR_NAMES_Q|UG_ATTR_NAMES_CSV|UG_ATTR_NAMES_Q_CSV|HAS_UG_ATTR|ugAttr|ugAttrQ|ugAttrCsv|ugAttrCsvQ|ugAttrNames|ugAttrNamesQ|ugAttrNamesCsv|ugAttrNamesCsvQ|hasUgAttr)\b`, false)
})
var inlineAttributeExpr = regexp.MustCompile(`\$\{\{([^\r\n\x{85}\x{2028}\x{2029}]*?)\}\}`)

type attributeDelta struct{ Policy *model.Policy }
type attributeZone struct {
	Policies     []*model.Policy
	PolicyDeltas []attributeDelta
}
type attributePacket struct {
	Policies      []*model.Policy
	PolicyDeltas  []attributeDelta
	TagPolicies   *struct{ Policies []*model.Policy }
	SecurityZones map[string]*attributeZone
}

// RangerPolicyDeltaUtil.hasPolicyDeltas returns true only for a material
// delta, including a packet whose only changes belong to a security zone.
func (p attributePacket) hasDeltas() bool {
	if len(p.Policies) > 0 || (p.TagPolicies != nil && len(p.TagPolicies.Policies) > 0) {
		return false
	}
	deltas := len(p.PolicyDeltas) > 0
	for _, z := range p.SecurityZones {
		if z != nil {
			if len(z.Policies) > 0 && len(z.PolicyDeltas) == 0 {
				return false
			}
			if len(z.Policies) == 0 && len(z.PolicyDeltas) > 0 {
				deltas = true
			}
		}
	}
	return deltas
}

func (packet attributePacket) referencesAttributes() (bool, error) {
	candidates := packet.Policies
	if packet.TagPolicies != nil {
		candidates = append(candidates, packet.TagPolicies.Policies...)
	}
	for _, d := range packet.PolicyDeltas {
		candidates = append(candidates, d.Policy)
	}
	for _, z := range packet.SecurityZones {
		if z != nil {
			candidates = append(candidates, z.Policies...)
			for _, d := range z.PolicyDeltas {
				candidates = append(candidates, d.Policy)
			}
		}
	}
	matcher, err := attributeDetector()
	if err != nil {
		return false, err
	}
	for _, p := range candidates {
		if p == nil {
			continue
		}
		scripts := []string{}
		addConditions := func(conditions []model.Condition) {
			for _, c := range conditions {
				scripts = append(scripts, c.Values...)
			}
		}
		addExpressions := func(s string) {
			for _, sub := range inlineAttributeExpr.FindAllStringSubmatch(s, -1) {
				scripts = append(scripts, sub[1])
			}
		}
		for _, r := range p.Resources {
			for _, v := range r.Values {
				addExpressions(v)
			}
		}
		addConditions(p.Conditions)
		for _, items := range [][]model.PolicyItem{p.PolicyItems, p.DenyPolicyItems, p.AllowExceptions, p.DenyExceptions} {
			for _, item := range items {
				addConditions(item.Conditions)
			}
		}
		for _, item := range p.DataMaskPolicyItems {
			addConditions(item.Conditions)
			if info := item.DataMaskInfo; info != nil {
				if info.ConditionExpr != nil {
					addExpressions(*info.ConditionExpr)
				}
				if info.ValueExpr != nil {
					addExpressions(*info.ValueExpr)
				}
			}
		}
		for _, item := range p.RowFilterPolicyItems {
			addConditions(item.Conditions)
			if info := item.RowFilterInfo; info != nil && info.FilterExpr != nil {
				addExpressions(*info.FilterExpr)
			}
		}
		for _, script := range scripts {
			if _, found, err := matcher.Find(script); found || err != nil {
				return found, err
			}
		}
	}
	return false, nil
}

func (s *Store) prepareUserEnricher(input *Documents, previous *generation) (bool, error) {
	data, added, err := s.options.implicitUserOptions().prepare(input.Policies, previous != nil && previous.addedUserEnricher)
	if err == nil {
		input.Policies = data
	}
	return added, err
}
