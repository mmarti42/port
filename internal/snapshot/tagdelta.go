package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// ApplyTagDelta materializes the effective tag lookup state. The wire
// protocol uses an empty tag type or resource signature as a deletion.
// A deduplicated delta needs Ranger's internal reference counts, so callers
// recover it with a full download.
func ApplyTagDelta(base, delta []byte) ([]byte, error) {
	type entityMap map[int64]json.RawMessage
	type wire struct {
		ServiceName                            string
		TagVersion                             *int64
		IsDelta, IsTagsDeduped                 bool
		Tags, TagDefinitions, ResourceToTagIDs entityMap
		ServiceResources                       []json.RawMessage
	}
	var old, change wire
	if err := json.Unmarshal(base, &old); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(delta, &change); err != nil {
		return nil, err
	}
	if old.IsDelta || !change.IsDelta || old.IsTagsDeduped || change.IsTagsDeduped || old.ServiceName == "" || old.ServiceName != change.ServiceName || old.TagVersion == nil || change.TagVersion == nil || *change.TagVersion <= *old.TagVersion {
		return nil, errors.New("tag delta needs a full non-deduplicated base from the same service and a newer version")
	}
	if old.Tags == nil {
		old.Tags = entityMap{}
	}
	if old.TagDefinitions == nil {
		old.TagDefinitions = entityMap{}
	}
	if old.ResourceToTagIDs == nil {
		old.ResourceToTagIDs = entityMap{}
	}
	for id, data := range change.TagDefinitions {
		old.TagDefinitions[id] = data
	}
	for id, data := range change.Tags {
		var tag struct{ Type string }
		if err := json.Unmarshal(data, &tag); err != nil {
			return nil, err
		}
		if tag.Type == "" {
			delete(old.Tags, id)
		} else {
			old.Tags[id] = data
		}
	}
	type resource struct {
		ID                *int64
		ResourceSignature string
	}
	read := func(data json.RawMessage) (resource, error) {
		var v resource
		if err := json.Unmarshal(data, &v); err != nil {
			return v, err
		}
		if v.ID == nil {
			return v, errors.New("missing tag service resource ID")
		}
		return v, nil
	}
	signatures := map[int64]string{}
	for _, data := range old.ServiceResources {
		v, err := read(data)
		if err != nil {
			return nil, err
		}
		signatures[*v.ID] = v.ResourceSignature
	}
	changed := map[int64]bool{}
	added := map[int64]json.RawMessage{}
	for _, data := range change.ServiceResources {
		v, err := read(data)
		if err != nil {
			return nil, err
		}
		id := *v.ID
		if v.ResourceSignature == "" {
			changed[id] = true
			delete(added, id)
			delete(old.ResourceToTagIDs, id)
		} else if prior, ok := signatures[id]; !ok || prior != v.ResourceSignature {
			changed[id] = true
			added[id] = data
		}
	}
	resources := make([]json.RawMessage, 0, len(old.ServiceResources)+len(added))
	for _, data := range old.ServiceResources {
		v, _ := read(data)
		if !changed[*v.ID] {
			resources = append(resources, data)
		}
	}
	var ids []int64
	for id := range added {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		resources = append(resources, added[id])
	}
	for id, data := range change.ResourceToTagIDs {
		old.ResourceToTagIDs[id] = data
	}
	if len(old.ResourceToTagIDs) == 0 {
		clear(old.Tags)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(base, &document); err != nil {
		return nil, err
	}
	for field, value := range map[string]any{"tagVersion": change.TagVersion, "isDelta": false, "isTagsDeduped": false, "tagDefinitions": old.TagDefinitions, "tags": old.Tags, "serviceResources": resources, "resourceToTagIds": old.ResourceToTagIDs} {
		b, err := json.Marshal(value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", field, err)
		}
		document[field] = b
	}
	return json.Marshal(document)
}
