package model

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// RangerUserStoreEnricher enables dedup.strings by default. StringUtil rebuilds
// the three displayed maps/sets with a HashMap or HashSet initially sized to
// the input. Keep the source key order for collisions; values stay private.
type userStoreDisplay struct {
	users, groups, memberships []string
	created                    time.Time
	defaultVersion             bool
}

func (s *RangerUserStore) UnmarshalJSON(raw []byte) error {
	type plain RangerUserStore
	var doc plain
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	display := &userStoreDisplay{}
	for name, dst := range map[string]*[]string{"userAttrMapping": &display.users, "groupAttrMapping": &display.groups, "userGroupMapping": &display.memberships} {
		*dst = objectKeyOrder(top[name])
	}
	if _, found := top["userStoreUpdateTime"]; !found {
		display.created = time.Now()
	}
	_, found := top["userStoreVersion"]
	display.defaultVersion = !found
	*s = RangerUserStore(doc)
	s.display = display
	return nil
}

// The original new RangerUserStore() sets its date when the retriever publishes
// the document. Preserve that date when the generated snapshot is cached.
func NewRetrievedUserStore(at time.Time, attrs map[string]map[string]string) *RangerUserStore {
	ms := at.UnixMilli()
	keys := slices.SortedFunc(maps.Keys(attrs), CompareJavaStrings)
	JavaHashMapOrder(keys)
	return &RangerUserStore{UserStoreVersion: &ms, UserStoreUpdateTime: json.RawMessage(strconv.FormatInt(ms, 10)), UserAttrMapping: attrs, display: &userStoreDisplay{users: keys}}
}

func objectKeyOrder(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return nil
	}
	var order []string
	seen := map[string]bool{}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil
		}
		name := key.(string)
		if !seen[name] {
			order = append(order, name)
			seen[name] = true
		}
		var discard json.RawMessage
		if err := d.Decode(&discard); err != nil {
			return nil
		}
	}
	return order
}

func mapOrder[V any](src map[string]V, order []string) []string {
	keys := make([]string, 0, len(src))
	seen := make(map[string]bool, len(order))
	for _, name := range order {
		if _, found := src[name]; found && !seen[name] {
			keys = append(keys, name)
			seen[name] = true
		}
	}
	if len(keys) < len(src) {
		for _, name := range slices.SortedFunc(maps.Keys(src), CompareJavaStrings) {
			if !seen[name] {
				keys = append(keys, name)
			}
		}
	}
	return keys
}

// Only these maps need insertion order. Retain it when passing a materialized
// snapshot to the Store or writing/reading the optional local cache.
func (s RangerUserStore) MarshalJSON() ([]byte, error) {
	type plain RangerUserStore
	encoded, err := json.Marshal(plain(s))
	if err != nil || s.display == nil {
		return encoded, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &doc); err != nil {
		return nil, err
	}
	for name, order := range map[string][]string{"userAttrMapping": s.display.users, "groupAttrMapping": s.display.groups, "userGroupMapping": s.display.memberships} {
		if len(order) == 0 {
			continue
		}
		var values map[string]json.RawMessage
		if err := json.Unmarshal(doc[name], &values); err != nil {
			return nil, err
		}
		ordered := javaObjectValue{keys: mapOrder(values, order), fields: make(map[string]any, len(values))}
		for k, v := range values {
			ordered.fields[k] = v
		}
		doc[name], err = json.Marshal(ordered)
		if err != nil {
			return nil, err
		}
	}
	if s.display.defaultVersion && s.UserStoreVersion == nil {
		doc["userStoreVersion"] = json.RawMessage("-1")
	}
	if !s.display.created.IsZero() && len(s.UserStoreUpdateTime) == 0 {
		doc["userStoreUpdateTime"] = json.RawMessage(strconv.FormatInt(s.display.created.UnixMilli(), 10))
	}
	return json.Marshal(doc)
}

func userStoreString(s *RangerUserStore) string {
	if s == nil {
		return "null"
	}
	meta := s.display
	if meta == nil {
		meta = &userStoreDisplay{}
	}
	version := "null"
	if s.UserStoreVersion != nil {
		version = strconv.FormatInt(*s.UserStoreVersion, 10)
	} else if meta.defaultVersion {
		version = "-1"
	}
	date := displayDate(s.UserStoreUpdateTime, meta.created)
	var b strings.Builder
	b.WriteString("RangerUserStore={userStoreVersion=" + version + ", userStoreUpdateTime=" + date + ", users={")
	writeKeys := func(names []string) {
		JavaHashMapOrderWithCapacity(names, len(names))
		for _, n := range names {
			b.WriteString(n)
			b.WriteByte(' ')
		}
	}
	writeKeys(mapOrder(s.UserAttrMapping, meta.users))
	b.WriteString("}, groups={")
	writeKeys(mapOrder(s.GroupAttrMapping, meta.groups))
	b.WriteString("}, userGroupMapping={")
	keys := mapOrder(s.UserGroupMapping, meta.memberships)
	JavaHashMapOrderWithCapacity(keys, len(keys))
	for _, name := range keys {
		b.WriteString(name)
		b.WriteByte('[')
		groups := make([]string, 0, len(s.UserGroupMapping[name]))
		seen := map[string]bool{}
		for _, g := range s.UserGroupMapping[name] {
			if !seen[g] {
				groups = append(groups, g)
				seen[g] = true
			}
		}
		// Jackson materializes Map<String,Set<String>> using a HashSet.
		JavaHashMapOrder(groups)
		writeKeys(groups)
		b.WriteString("] ")
	}
	b.WriteString("}}")
	return b.String()
}

func displayDate(raw json.RawMessage, created time.Time) string {
	at := created
	if len(raw) > 0 {
		if string(raw) == "null" {
			return "null"
		}
		if n, err := strconv.ParseInt(string(raw), 10, 64); err == nil {
			at = time.UnixMilli(n)
		} else {
			var text string
			if json.Unmarshal(raw, &text) != nil {
				return "null"
			}
			for _, format := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999Z0700", "20060102-15:04:05.000-0700", "2006-01-02 15:04:05", "2006-01-02"} {
				parsed, err := time.Parse(format, text)
				if err == nil {
					at = parsed
					break
				}
			}
			if at.IsZero() {
				if n, err := strconv.ParseInt(text, 10, 64); err == nil {
					at = time.UnixMilli(n)
				}
			}
		}
	}
	if at.IsZero() {
		return "null"
	}
	return at.In(time.Local).Format("Mon Jan 02 15:04:05 MST 2006")
}
