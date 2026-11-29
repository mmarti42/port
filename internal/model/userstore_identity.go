package model

import (
	"bytes"
	"encoding/json"
	"maps"
)

// Private decoder metadata. Client JSON cannot provide identities, reader kind
// or this marker. Order is observed while decoding the actual document.
type userStoreReferences struct {
	uncertainOrder bool
	retrieved      *RetrievedReferences
	attributes     map[string][]string
	nulls          map[string]map[string]bool
	names          map[string]JavaStringIdentity
}

func decodeUserStoreReferences(raw json.RawMessage) *userStoreReferences {
	refs := &userStoreReferences{attributes: map[string][]string{}, nulls: map[string]map[string]bool{}}
	var users map[string]json.RawMessage
	_ = json.Unmarshal(raw, &users)
	for user, encoded := range users {
		refs.attributes[user] = objectKeyOrder(encoded)
		var attrs map[string]json.RawMessage
		_ = json.Unmarshal(encoded, &attrs)
		for key, value := range attrs {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				if refs.nulls[user] == nil {
					refs.nulls[user] = map[string]bool{}
				}
				refs.nulls[user][key] = true
			}
		}
	}
	return refs
}

func (refs *userStoreReferences) project(name func(string) string) *userStoreReferences {
	if refs == nil {
		return nil
	}
	return &userStoreReferences{
		attributes: mapNames(refs.attributes, name, func(v []string) []string { return nameList(v, name) }),
		nulls:      mapNames(refs.nulls, name, func(v map[string]bool) map[string]bool { return mapNames(v, name, func(b bool) bool { return b }) }),
		names:      mapNames(refs.names, name, func(id JavaStringIdentity) JavaStringIdentity { return id }),
	}
}

func (s RangerUserStore) prepareReferences(reader UserStoreReader, dedup bool, users []string) *userStoreReferences {
	if s.display == nil || s.display.references == nil {
		return nil
	}
	source := s.display.references
	refs := &userStoreReferences{attributes: maps.Clone(source.attributes), nulls: source.nulls, retrieved: source.retrieved}
	refs.uncertainOrder = reader == UserStoreCachedUnordered || reader == UserStoreRetrieved && source.retrieved != nil && !source.retrieved.OrderKnown
	refs.names = make(map[string]JavaStringIdentity, len(users))
	var publication uint64
	if reader == UserStoreOpaque {
		publication = nextPublication()
	}
	table := map[string]JavaStringIdentity{}
	var repeated map[string]bool
	if refs.uncertainOrder {
		repeated = make(map[string]bool)
	}
	register := func(value string, id JavaStringIdentity) JavaStringIdentity {
		if !dedup {
			return id
		}
		if first, found := table[value]; found {
			if repeated != nil {
				repeated[value] = true
			}
			return first
		}
		table[value] = id
		return id
	}
	keyID := func(value string) JavaStringIdentity {
		if reader == UserStoreJackson || reader == UserStoreCachedUnordered {
			return javaInternedString(value)
		}
		if reader == UserStoreGson && value != "" {
			return FreshJavaString(value)
		}
		return JavaStringIdentity{}
	}
	// StringUtil processes each outer key BEFORE that user's inner map. The
	// user map is the first field processed by RangerUserStore.dedupStrings.
	for _, user := range users {
		if reader == UserStoreOpaque {
			refs.names[user] = publishedOpaqueJavaString(publication)
		} else {
			id := keyID(user)
			if reader == UserStoreRetrieved && source.retrieved != nil {
				id = source.retrieved.UserOrigins[user].identity(user)
			}
			refs.names[user] = register(user, id)
		}
		order := mapOrder(s.UserAttrMapping[user], source.attributes[user])
		for _, key := range order {
			if reader != UserStoreOpaque {
				id := keyID(key)
				if reader == UserStoreRetrieved && source.retrieved != nil {
					id = source.retrieved.AttributeOrigins[user][key].identity(key)
				}
				register(key, id)
				if !source.nulls[user][key] {
					value := s.UserAttrMapping[user][key]
					var id JavaStringIdentity
					if value != "" {
						id = FreshJavaString(value)
					}
					register(value, id)
				}
			}
		}
		if dedup {
			JavaHashMapOrderWithCapacity(order, len(order))
		}
		refs.attributes[user] = order
	}
	if refs.uncertainOrder {
		// A shared String table picks its first occurrence. A missing order
		// witness must never manufacture the winner of a dedup collision.
		for user := range repeated {
			delete(refs.names, user)
		}
	}
	return refs
}

// UserNameStringIdentities returns a copy of proved references after the stock
// reader/dedup stage. Opaque names carry only a publication witness, which
// cannot distinguish native or interned references.
func (s *RangerUserStore) UserNameStringIdentities() map[string]JavaStringIdentity {
	if s == nil || s.display == nil || s.display.references == nil {
		return nil
	}
	return maps.Clone(s.display.references.names)
}

func (s RangerUserStore) orderedUserAttributes(values map[string]json.RawMessage) error {
	if s.display.references == nil {
		return nil
	}
	for user, raw := range values {
		if bytes.Equal(raw, []byte("null")) {
			continue
		}
		var attrs map[string]json.RawMessage
		if err := json.Unmarshal(raw, &attrs); err != nil {
			return err
		}
		ordered := javaObjectValue{keys: mapOrder(attrs, s.display.references.attributes[user]), fields: make(map[string]any, len(attrs))}
		for k, v := range attrs {
			ordered.fields[k] = v
		}
		encoded, err := json.Marshal(ordered)
		if err != nil {
			return err
		}
		values[user] = encoded
	}
	return nil
}
