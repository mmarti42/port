// Package tagenricher ports the request-tag selection in Apache Ranger 2.9.0
// RangerTagEnricher, RangerServiceResourceMatcher, and RangerTagForEval.
// It compiles a full ServiceTags snapshot; downloading and publishing updates
// belong to the caller. Lookup scans immutable compiled resources instead of
// Ranger's trie and cache, without changing matching semantics.
package tagenricher

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/validityschedule"
)

var ErrTagDelta = errors.New("tag enricher requires a full ServiceTags snapshot")

// Enricher is an immutable compiled full snapshot and is safe for concurrent
// requests. Construction and returned tags do not retain mutable caller maps.
type Enricher struct {
	resources []serviceResourceMatcher
	tags      map[int64]compiledTag
	allTags   []compiledTag
	active    bool
}

type compiledTag struct {
	typeName   string
	attributes map[string]string
	options    map[string]json.RawMessage
	identity   string
	periods    []*validityschedule.Evaluator
}

// New compiles the default string matchers used by Greenplum and Hive resource
// definitions. Unimplemented resource matcher classes/options return errors;
// resources outside a valid hierarchy are ignored as in RangerTagEnricher.
// The service instance name is carried by ServiceTags, independently of the
// service type named by def.Name. A nil snapshot represents no installed tags.
func New(def model.ServiceDef, tags *model.ServiceTags) (*Enricher, error) {
	if tags != nil && tags.IsDelta {
		return nil, ErrTagDelta
	}
	if tags == nil || len(tags.ServiceResources) == 0 {
		return &Enricher{tags: make(map[int64]compiledTag)}, nil
	}
	schema, err := newResourceSchema(def)
	if err != nil {
		return nil, err
	}
	enricher := &Enricher{tags: make(map[int64]compiledTag)}
	if tags == nil {
		return enricher, nil
	}
	if tags.IsDelta {
		return nil, ErrTagDelta
	}
	// Java processServiceTags returns no enrichment data when no service
	// resources are present, even if its tags map is non-empty.
	enricher.active = len(tags.ServiceResources) != 0
	ids := slices.Sorted(maps.Keys(tags.Tags))
	for _, id := range ids {
		tag, err := compileTag(tags.Tags[id])
		if err != nil {
			return nil, fmt.Errorf("tag %d: %w", id, err)
		}
		enricher.tags[id] = tag
		enricher.allTags = append(enricher.allTags, tag)
	}
	for _, resource := range tags.ServiceResources {
		matcher, ok, err := schema.compile(resource)
		if err != nil {
			return nil, fmt.Errorf("service resource %v: %w", resource.ID, err)
		}
		if !ok || resource.ID == nil {
			continue
		}
		matcher.tagIDs = slices.Clone(tags.ResourceToTagIDs[*resource.ID])
		enricher.resources = append(enricher.resources, matcher)
	}
	return enricher, nil
}

// Enrich returns applicable tags annotated with the relationship between the
// tagged resource and the requested resource. For a regular SELF request,
// descendant tags are omitted. Any-access and SELF_OR_DESCENDANTS requests also
// include descendants. Missing AccessTime uses the current time once per call.
//
// Ranger's special case for an empty resource and any access returns every tag
// as DESCENDANT, including unassociated tags, without checking validity periods.
func (e *Enricher) Enrich(request model.AccessRequest) ([]model.TagForEval, error) {
	if request.ResourceMatchingScope != "" && request.ResourceMatchingScope != "SELF" && request.ResourceMatchingScope != "SELF_OR_DESCENDANTS" {
		return nil, fmt.Errorf("unsupported resource matching scope %q", request.ResourceMatchingScope)
	}
	if !e.active {
		return nil, nil
	}
	var result []model.TagForEval
	seen := make(map[string]bool)
	add := func(tag compiledTag, matchType string) {
		identity := matchType + ":" + tag.identity
		if !seen[identity] {
			seen[identity] = true
			result = append(result, model.TagForEval{Type: tag.typeName, Attributes: maps.Clone(tag.attributes), Options: cloneTagOptions(tag.options), MatchType: matchType, HasValidityPeriods: len(tag.periods) > 0})
		}
	}
	if len(request.Resource.Elements) == 0 && request.IsAny() {
		for _, tag := range e.allTags {
			add(tag, "DESCENDANT")
		}
		return result, nil
	}
	at := time.Now()
	if request.AccessTime != nil {
		at = request.AccessTime.Time
	}
	includeDescendants := request.IsAny() || request.ResourceMatchingScope == "SELF_OR_DESCENDANTS"
	for _, resource := range e.resources {
		matchType := resource.matchType(request.Resource.Elements)
		if matchType == "NONE" || (matchType == "DESCENDANT" && !includeDescendants) {
			continue
		}
		for _, id := range resource.tagIDs {
			if tag, ok := e.tags[id]; ok && tag.applicable(at) {
				add(tag, matchType)
			}
		}
	}
	return result, nil
}

func compileTag(tag model.Tag) (compiledTag, error) {
	result := compiledTag{typeName: tag.Type, attributes: maps.Clone(tag.Attributes), options: cloneTagOptions(tag.Options)}
	if result.attributes == nil {
		result.attributes = make(map[string]string)
	}
	periods := tag.ValidityPeriods
	if len(periods) == 0 {
		if raw, ok := tag.Options["TAG_VALIDITY_PERIODS"]; ok {
			var encoded string
			// RangerTagForEval uses this legacy option only when it is a
			// string. Other option values have no effect on applicability.
			if json.Unmarshal(raw, &encoded) == nil && encoded != "" {
				if err := json.Unmarshal([]byte(encoded), &periods); err != nil {
					return result, fmt.Errorf("decode TAG_VALIDITY_PERIODS: %w", err)
				}
			}
		}
	}
	for index, period := range periods {
		raw, err := json.Marshal(period)
		if err != nil {
			return result, err
		}
		// The validator needs a reference only when startTime is absent.
		// An epoch reference keeps historical downloaded periods usable.
		evaluator, failures := validityschedule.Compile(raw, time.Local, time.Unix(0, 0))
		if len(failures) != 0 {
			return result, fmt.Errorf("validity period %d: %w", index, errors.Join(failures...))
		}
		result.periods = append(result.periods, evaluator)
	}
	// RangerTagForEval equality excludes database IDs and metadata, but
	// includes attributes, options, validity periods, type, and match type.
	options := tag.Options
	if options == nil {
		options = make(map[string]json.RawMessage)
	}
	if periods == nil {
		periods = []model.ValiditySchedule{}
	}
	identity, err := json.Marshal(struct {
		Type       string                     `json:"type"`
		Attributes map[string]string          `json:"attributes"`
		Options    map[string]json.RawMessage `json:"options"`
		Periods    []model.ValiditySchedule   `json:"validityPeriods"`
	}{result.typeName, result.attributes, options, periods})
	if err != nil {
		return result, err
	}
	result.identity = string(identity)
	return result, nil
}

func cloneTagOptions(options map[string]json.RawMessage) map[string]json.RawMessage {
	if options == nil {
		return map[string]json.RawMessage{}
	}
	result := make(map[string]json.RawMessage, len(options))
	for key, value := range options {
		result[key] = slices.Clone(value)
	}
	return result
}

func (tag compiledTag) applicable(at time.Time) bool {
	if len(tag.periods) == 0 {
		return true
	}
	for _, period := range tag.periods {
		if period.Applicable(at) {
			return true
		}
	}
	return false
}
