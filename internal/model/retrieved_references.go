package model

import (
	"encoding/json"
	"github.com/mmarti42/port/internal/jtext"
)

// RetrievedKeyOrigin is evidence about how one of Ranger's stock retrievers
// obtained a String. These markers are never decoded from user-supplied JSON.
type RetrievedKeyOrigin uint8

const (
	RetrievedUnknown   RetrievedKeyOrigin = iota
	RetrievedFresh                        // a nonempty Properties key or JSON String field value
	RetrievedFieldName                    // a field name decoded by the stock GetFromURL Jackson mapper
)

func (origin RetrievedKeyOrigin) identity(value string) JavaStringIdentity {
	switch origin {
	case RetrievedFieldName:
		return javaInternedString(value)
	case RetrievedFresh:
		if value != "" {
			return FreshJavaString(value)
		}
	}
	return JavaStringIdentity{}
}

type RetrievedReferences struct {
	Users            []string
	Attributes       map[string][]string
	UserOrigins      map[string]RetrievedKeyOrigin
	AttributeOrigins map[string]map[string]RetrievedKeyOrigin
	OrderKnown       bool
}

// ObserveURLFields follows GetFromURL.toUserAttributes: Jackson's body map
// has JSON insertion order and the returned outer/inner maps are HashMaps.
func (p *RetrievedReferences) ObserveURLFields(raw json.RawMessage) {
	var rows map[string]json.RawMessage
	_ = json.Unmarshal(raw, &rows)
	p.Users = nameList(objectKeyOrder(raw), jtext.Unshield)
	JavaHashMapOrder(p.Users)
	p.Attributes = make(map[string][]string, len(rows))
	for name, attrs := range rows {
		keys := nameList(objectKeyOrder(attrs), jtext.Unshield)
		JavaHashMapOrder(keys)
		p.Attributes[jtext.Unshield(name)] = keys
	}
}

// WithRetrievedReferences is called with new, private transport metadata at
// publication. Data and references belong to the same immutable generation.
func (s *RangerUserStore) WithRetrievedReferences(proof RetrievedReferences) *RangerUserStore {
	meta := *s.display
	meta.users = proof.Users
	meta.references = &userStoreReferences{attributes: proof.Attributes, retrieved: &proof}
	copy := *s
	copy.display = &meta
	return &copy
}

func (s *RangerUserStore) HasRetrievedReferences() bool {
	return s != nil && s.display != nil && s.display.references != nil &&
		s.display.references.retrieved != nil
}

func (s *RangerUserStore) RetrievedOrderKnown() bool {
	return s.HasRetrievedReferences() && s.display.references.retrieved.OrderKnown
}

// When source order is uncertain, an alias with two owners cannot safely
// pick the last iterator entry for email normalization.
func (s *RangerUserStore) AmbiguousRetrievedEmails() map[string]bool {
	if s == nil || s.display == nil || s.display.references == nil || !s.display.references.uncertainOrder {
		return nil
	}
	seen := make(map[string]bool)
	duplicates := make(map[string]bool)
	for _, attrs := range s.UserAttrMapping {
		email := attrs["_emailAddress"]
		if JavaBlank(email) {
			continue
		}
		if seen[email] {
			duplicates[email] = true
		}
		seen[email] = true
	}
	return duplicates
}
