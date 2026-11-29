package model

import (
	"bytes"
	"encoding/json"
	"github.com/mmarti42/port/internal/jtext"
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
	prepared                   bool
	references                 *userStoreReferences
}

func (s *RangerUserStore) UnmarshalJSON(raw []byte) error {
	original := raw
	var err error
	raw, err = jtext.ShieldJSON(raw)
	if err != nil {
		return err
	}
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
	display.references = decodeUserStoreReferences(top["userAttrMapping"])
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
	if !bytes.Equal(original, raw) {
		*s = s.projectNames(jtext.Unshield)
	}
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

// UsersByEmail follows RangerUserStoreUtil.buildUserEmailToNameMap. When two
// users share an address, the last entry in the published attribute map wins.
func (s *RangerUserStore) UsersByEmail() map[string]string {
	var order []string
	if s.display != nil {
		order = s.display.users
	}
	index := make(map[string]string)
	for _, user := range mapOrder(s.UserAttrMapping, order) {
		email := s.UserAttrMapping[user]["_emailAddress"]
		if !JavaBlank(email) {
			index[email] = user
		}
	}
	return index
}

// Only these maps need insertion order. Retain it when passing a materialized
// snapshot to the Store or writing/reading the optional local cache.
func (s RangerUserStore) MarshalJSON() ([]byte, error) {
	return s.marshal(false)
}

// Jackson writes RangerUserStore with NON_EMPTY inclusion. Missing top-level
// attribute maps stay null after a restart; absent dates use the constructor default.
func (s RangerUserStore) CacheJSON() ([]byte, error) {
	return s.marshal(true)
}

func (s RangerUserStore) marshal(cache bool) ([]byte, error) {
	safe := s.projectNames(jtext.Shield)
	raw, err := safe.marshalProjected(cache)
	if err != nil {
		return nil, err
	}
	return jtext.UnshieldJSON(raw)
}
func (s RangerUserStore) marshalProjected(cache bool) ([]byte, error) {
	type plain RangerUserStore
	encoded, err := json.Marshal(plain(s))
	if err != nil || s.display == nil && !cache {
		return encoded, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &doc); err != nil {
		return nil, err
	}
	if s.display == nil {
		s.display = &userStoreDisplay{}
	}
	for name, order := range map[string][]string{"userAttrMapping": s.display.users, "groupAttrMapping": s.display.groups, "userGroupMapping": s.display.memberships} {
		if len(order) == 0 {
			continue
		}
		var values map[string]json.RawMessage
		if err := json.Unmarshal(doc[name], &values); err != nil {
			return nil, err
		}
		if name == "userAttrMapping" {
			if err := s.orderedUserAttributes(values); err != nil {
				return nil, err
			}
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
	if cache {
		maps.DeleteFunc(doc, func(_ string, value json.RawMessage) bool {
			return bytes.Equal(value, []byte("null")) || bytes.Equal(value, []byte("{}"))
		})
	}
	return json.Marshal(doc)
}

// UserStoreReader identifies the collection implementation the Java source
// constructs. Ranger Admin and the plugin cache use Jackson's HashSet;
// EmbeddedResourcePolicySource uses Gson's insertion-ordered LinkedHashSet.
type UserStoreReader int

const (
	UserStoreJackson UserStoreReader = iota
	UserStoreGson
	// UserStoreOpaque retains Jackson-style collection order without claiming
	// the original references of a materialized non-JSON transport.
	UserStoreOpaque
	UserStoreRetrieved
	UserStoreCachedUnordered
)

// ForEnricher produces the collections seen after setRangerUserStore. It
// preserves the original document so other generations can use their own order.
func (s RangerUserStore) ForEnricher(reader UserStoreReader, dedup bool) *RangerUserStore {
	var meta userStoreDisplay
	if s.display != nil {
		meta = *s.display
	}
	meta.users = mapOrder(s.UserAttrMapping, meta.users)
	meta.references = s.prepareReferences(reader, dedup, meta.users)
	meta.groups = mapOrder(s.GroupAttrMapping, meta.groups)
	meta.memberships = mapOrder(s.UserGroupMapping, meta.memberships)
	if dedup {
		for _, names := range [][]string{meta.users, meta.groups, meta.memberships} {
			JavaHashMapOrderWithCapacity(names, len(names))
		}
	}
	if s.UserGroupMapping != nil {
		memberships := make(map[string][]string, len(s.UserGroupMapping))
		for user, source := range s.UserGroupMapping {
			if source == nil {
				memberships[user] = nil
				continue
			}
			names := make([]string, 0, len(source))
			seen := make(map[string]bool, len(source))
			for _, name := range source {
				if !seen[name] {
					names = append(names, name)
					seen[name] = true
				}
			}
			if reader != UserStoreGson {
				JavaHashMapOrder(names)
			}
			if dedup {
				JavaHashMapOrderWithCapacity(names, len(names))
			}
			memberships[user] = names
		}
		s.UserGroupMapping = memberships
	}
	meta.prepared = true
	s.display = &meta
	return &s
}

func userStoreString(s *RangerUserStore) string {
	if s == nil {
		return "null"
	}
	if s.display == nil || !s.display.prepared {
		s = s.ForEnricher(UserStoreJackson, true)
	}
	meta := s.display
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
		for _, n := range names {
			b.WriteString(n)
			b.WriteByte(' ')
		}
	}
	writeKeys(meta.users)
	b.WriteString("}, groups={")
	writeKeys(meta.groups)
	b.WriteString("}, userGroupMapping={")
	for _, name := range meta.memberships {
		b.WriteString(name)
		b.WriteByte('[')
		writeKeys(s.UserGroupMapping[name])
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
