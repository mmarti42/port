package userstoreretriever

import (
	"maps"
	"math/bits"
	"slices"

	"github.com/mmarti42/port/internal/model"
)

// sourceMaps records first insertion separately from replacement of a value.
// Java putAll retains the original key object when two retrievers supply a user.
type sourceMaps struct {
	values           attributes
	proof            model.RetrievedReferences
	capacity         int
	mergedAttributes map[string]bool
}

func newSourceMaps() *sourceMaps {
	return &sourceMaps{values: make(attributes), mergedAttributes: make(map[string]bool), proof: model.RetrievedReferences{
		Attributes: make(map[string][]string), UserOrigins: make(map[string]model.RetrievedKeyOrigin),
		AttributeOrigins: make(map[string]map[string]model.RetrievedKeyOrigin), OrderKnown: true,
	}}
}

func (m *sourceMaps) merge(values attributes, incoming model.RetrievedReferences, origin model.RetrievedKeyOrigin) {
	if len(values) == 0 {
		return
	}
	if len(m.values) == 0 {
		m.capacity = firstPutAllCapacity(len(values))
	}
	if incoming.Users == nil {
		incoming.Users = slices.SortedFunc(maps.Keys(values), model.CompareJavaStrings)
		model.JavaHashMapOrder(incoming.Users)
		// Materialized role memberships lack the original insertion order.
		if len(values) > 1 {
			m.proof.OrderKnown = false
		}
	}
	for _, user := range incoming.Users {
		attrs := values[user]
		if m.values[user] == nil {
			m.proof.Users = append(m.proof.Users, user)
			m.proof.UserOrigins[user] = origin
			m.proof.AttributeOrigins[user] = make(map[string]model.RetrievedKeyOrigin)
			m.values[user] = make(map[string]string)
		} else {
			m.mergedAttributes[user] = true
			if len(m.values[user]) >= 8 || len(attrs) > 12 {
				// A large putAll can pre-resize or retain a tree shape that
				// cannot be reconstructed from its incoming entry iteration.
				m.proof.OrderKnown = false
			}
		}
		keys := incoming.Attributes[user]
		if keys == nil {
			keys = slices.SortedFunc(maps.Keys(attrs), model.CompareJavaStrings)
		}
		for _, k := range keys {
			if _, seen := m.values[user][k]; !seen {
				m.proof.Attributes[user] = append(m.proof.Attributes[user], k)
				m.proof.AttributeOrigins[user][k] = origin
			}
			m.values[user][k] = attrs[k]
		}
	}
}

// java.util.HashMap.putMapEntries on an empty, default HashMap computes
// (float) size / loadFactor + 1.0f, truncates to int, then calls tableSizeFor.
// Keep the two single-precision rounding steps before the power-of-two step.
func firstPutAllCapacity(size int) int {
	if size == 0 {
		return 0
	}
	const maximumCapacity = 1 << 30
	scaled := float32(float32(size) / 0.75)
	target := float32(scaled + 1)
	if target >= maximumCapacity {
		return maximumCapacity
	}
	return 1 << bits.Len32(uint32(target)-1)
}

func (m *sourceMaps) references() model.RetrievedReferences {
	model.JavaHashMapOrderWithCapacity(m.proof.Users, m.capacity)
	for user := range m.mergedAttributes {
		model.JavaHashMapOrder(m.proof.Attributes[user])
	}
	return m.proof
}
