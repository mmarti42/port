// Package securityzone ports Apache Ranger 2.9.0 RangerSecurityZoneMatcher and
// the repository selection rules in zoneAwareAccessEvaluationWithNoAudit.
package securityzone

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"unicode/utf16"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/snapshot"
	"github.com/mmarti42/port/internal/tagenricher"
)

// Matcher selects resource zones independently of access grants. Empty zone
// names in its results denote the default, unzoned resource repository.
type Matcher struct {
	selectors *tagenricher.Enricher
	tagZones  map[string]bool
	names     []string
}

// Selection describes Java's ordered evaluation and optional fallback. Evaluate
// Primary until the first allow. Fallback applies only to empty-resource any
// requests: it replaces the primary result only when a fallback allows access.
type Selection struct {
	DisabledScript bool
	Primary        []string
	Fallback       []string
	Matched        []string
}

// New compiles selectors from the securityZones map. Its map keys, rather than
// the redundant zoneName field, identify the zone as in Ranger. Resource
// matching reuses the same immutable default matcher as RangerTagEnricher;
// synthetic tags are only an internal adapter and carry no access privileges.
func New(def model.ServiceDef, zones map[string]*snapshot.SecurityZoneInfo) (*Matcher, error) {
	matcher := &Matcher{tagZones: make(map[string]bool)}
	tags := &model.ServiceTags{Tags: make(map[int64]model.Tag), ResourceToTagIDs: make(map[int64][]int64)}
	recursive := make(map[string]bool, len(def.Resources))
	for _, field := range def.Resources {
		recursive[field.Name] = field.RecursiveSupported
	}
	var id int64
	for _, name := range slices.Sorted(maps.Keys(zones)) {
		zone := zones[name]
		if name == "" || zone == nil {
			return nil, fmt.Errorf("security zone %q must have a non-empty name and definition", name)
		}
		matcher.names = append(matcher.names, name)
		matcher.tagZones[name] = zone.ContainsAssociatedTagService != nil && *zone.ContainsAssociatedTagService
		for _, selector := range zone.Resources {
			id++
			resourceID := id
			resource := model.ServiceResource{ModelObject: model.ModelObject{ID: &resourceID}, ResourceElements: make(map[string]model.PolicyResource)}
			for field, values := range selector {
				resource.ResourceElements[field] = model.PolicyResource{Values: slices.Clone(values), IsRecursive: recursive[field]}
			}
			tags.ServiceResources = append(tags.ServiceResources, resource)
			// Distinct selectors remain distinct until the zone set is built.
			tags.Tags[id] = model.Tag{Type: name, Attributes: map[string]string{"selector": strconv.FormatInt(id, 10)}}
			tags.ResourceToTagIDs[id] = []int64{id}
		}
	}
	var err error
	matcher.selectors, err = tagenricher.New(def, tags)
	if err != nil {
		return nil, fmt.Errorf("compile security zone selectors: %w", err)
	}
	javaHashOrder(matcher.names, 16)
	return matcher, nil
}

// HasTagService reports whether this zone uses tag policies bearing the same
// zoneName. Otherwise it uses tag policies with an empty/default zoneName.
func (m *Matcher) HasTagService(zone string) bool { return m.tagZones[zone] }

// Names returns all named resource repositories, including zones without a
// matching selector. The returned slice is owned by the caller.
func (m *Matcher) Names() []string { return slices.Clone(m.names) }

// ZonesForResourceAndChildren includes every matching ancestor, self, or
// descendant zone. A DESCENDANT match also adds the empty/default zone: a parent
// resource can contain both zoned and unzoned children. An empty resource has no
// selector matches, matching Ranger's resource-trie retrieval behavior.
func (m *Matcher) ZonesForResourceAndChildren(resource model.AccessResource) ([]string, error) {
	if len(resource.Elements) == 0 {
		if m.selectors.HasScriptSelectors() {
			return nil, model.ErrJavaScriptDisabled
		}
		return nil, nil
	}
	tags, err := m.selectors.Enrich(model.AccessRequest{Resource: resource, AccessType: "_any"})
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool)
	var names []string
	add := func(name string) {
		if !set[name] {
			set[name] = true
			names = append(names, name)
		}
	}
	for _, tag := range tags {
		if tag.MatchType == "DESCENDANT" {
			add("")
		}
		add(tag.Type)
	}
	// Ranger returns a Java HashSet initialized with the number of candidate
	// selectors. Reproduce string hash bucket traversal for stable repository
	// precedence; insertion order resolves an equal bucket as in HashMap.
	javaHashOrder(names, len(tags))
	return names, nil
}

// Plan applies Ranger's zone dispatch rules. A concrete access matching more
// than one zone falls back to the default repository; it is not a zone conflict
// denial. Any access can succeed in any selected repository.
func (m *Matcher) Plan(request model.AccessRequest) (Selection, error) {
	if request.ResourceMatchingScope != "" && request.ResourceMatchingScope != "SELF" && request.ResourceMatchingScope != "SELF_OR_DESCENDANTS" {
		return Selection{}, fmt.Errorf("unsupported resource matching scope %q", request.ResourceMatchingScope)
	}
	zones, err := m.ZonesForResourceAndChildren(request.Resource)
	if errors.Is(err, model.ErrJavaScriptDisabled) {
		return Selection{DisabledScript: true}, nil
	}
	if err != nil {
		return Selection{}, err
	}
	matched := zones
	if len(zones) == 0 || (len(zones) > 1 && !request.IsAny()) {
		zones = []string{""}
	}
	selection := Selection{Primary: zones, Matched: matched}
	if request.IsAny() && len(request.Resource.Elements) == 0 {
		selection.Fallback = m.Names()
	}
	return selection, nil
}

func javaHashOrder(names []string, initialCapacity int) {
	capacity := 1
	for capacity < initialCapacity {
		capacity *= 2
	}
	for len(names) > capacity*3/4 {
		capacity *= 2
	}
	hash := func(name string) uint32 {
		var value uint32
		for _, unit := range utf16.Encode([]rune(name)) {
			value = value*31 + uint32(unit)
		}
		return (value ^ value>>16) & uint32(capacity-1)
	}
	slices.SortStableFunc(names, func(a, b string) int { return cmp.Compare(hash(a), hash(b)) })
}
