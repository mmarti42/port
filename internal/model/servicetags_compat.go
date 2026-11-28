package model

import (
	"encoding/json"
	"fmt"
	"strconv"
)

// TagIDMappings accepts Gson's JSON numbers and quoted decimal strings for
// List<Long>. Ranger's original dev_hive_tag.json uses both wire forms.
type TagIDMappings map[int64][]int64

func (mapping *TagIDMappings) UnmarshalJSON(data []byte) error {
	var wire map[int64][]json.RawMessage
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	var decoded TagIDMappings
	if wire != nil {
		decoded = make(TagIDMappings, len(wire))
		for resource, values := range wire {
			ids := make([]int64, len(values))
			for index, raw := range values {
				text := string(raw)
				if len(raw) > 0 && raw[0] == '"' {
					if err := json.Unmarshal(raw, &text); err != nil {
						return err
					}
				}
				id, err := strconv.ParseInt(text, 10, 64)
				if err != nil {
					return fmt.Errorf("resourceToTagIds[%d][%d]: %w", resource, index, err)
				}
				ids[index] = id
			}
			decoded[resource] = ids
		}
	}
	*mapping = decoded
	return nil
}
