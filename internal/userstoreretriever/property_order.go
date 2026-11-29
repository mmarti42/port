package userstoreretriever

import (
	"slices"

	"github.com/mmarti42/port/internal/model"
)

// A Properties.load(InputStream) is a sequential series of puts into JDK 17
// Properties' ConcurrentHashMap(8). Only its eventual entry iteration matters.
// Tree buckets enumerate their linked list: new entries enter at its head.
// Store those buckets backwards so a new entry costs one append.
type propertyOrder struct {
	bins  []propertyBin
	count int
}

type propertyBin struct {
	entries []propertyKey
	tree    bool
}

type propertyKey struct {
	name string
	hash uint32
}

func (o *propertyOrder) put(name string, exists bool) {
	if o.bins == nil {
		o.bins = make([]propertyBin, 16)
	}
	key := propertyKey{name, model.JavaSpreadHash(name) & 0x7fffffff}
	b := &o.bins[int(key.hash)&(len(o.bins)-1)]
	visited := len(b.entries)
	if !exists {
		b.entries = append(b.entries, key)
		o.count++
	} else if !b.tree {
		// Updating the eighth key in a chain can also trigger treeifyBin.
		visited = slices.Index(b.entries, key) + 1
	}
	if !b.tree && visited >= 8 {
		if len(o.bins) < 64 {
			// treeifyBin calls tryPresize(2 * capacity), whose target
			// rounds (size + size/2 + 1) up to a power of two.
			target := 4 * len(o.bins)
			for target > len(o.bins)*3/4 {
				o.grow()
			}
		} else {
			slices.Reverse(b.entries)
			b.tree = true
		}
	}
	if !exists && o.count >= len(o.bins)*3/4 {
		o.grow()
	}
}

func (o *propertyOrder) grow() {
	oldCapacity := len(o.bins)
	next := make([]propertyBin, 2*oldCapacity)
	for index, bin := range o.bins {
		keys := bin.entries
		if len(keys) == 0 {
			continue
		}
		if bin.tree {
			slices.Reverse(keys)
		} else {
			// ConcurrentHashMap.transfer reuses the final run going to one
			// side and prepends each earlier node to its new bucket.
			lastRun := len(keys) - 1
			for lastRun > 0 && (keys[lastRun-1].hash^keys[lastRun].hash)&uint32(oldCapacity) == 0 {
				lastRun--
			}
			slices.Reverse(keys[:lastRun])
		}
		for _, key := range keys {
			dest := &next[int(key.hash)&(len(next)-1)]
			dest.entries = append(dest.entries, key)
		}
		if bin.tree {
			for _, i := range []int{index, index + oldCapacity} {
				if len(next[i].entries) > 6 {
					next[i].tree = true
					slices.Reverse(next[i].entries)
				}
			}
		}
	}
	o.bins = next
}

func (o *propertyOrder) names() []string {
	names := make([]string, 0, o.count)
	for _, bin := range o.bins {
		start := len(names)
		for _, key := range bin.entries {
			names = append(names, key.name)
		}
		if bin.tree {
			slices.Reverse(names[start:])
		}
	}
	return names
}
