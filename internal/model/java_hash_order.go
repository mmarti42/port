package model

import (
	"cmp"
	"slices"

	"github.com/mmarti42/port/internal/jtext"
)

// Ranger iterates Java HashMap option keys and HashSet role names. Traversal
// order determines both the winner of an attribute collision and the text of a
// comma-joined role list. Buckets normally keep insertion order. Dense buckets
// resize early and then use a red-black tree with its root first in the list.
type entry struct {
	name                string
	hash                int32
	null                bool
	parent, left, right *entry
	red                 bool
}

type bucket struct {
	list []*entry
	root *entry
}

// JavaHashMapOrder reorders distinct string keys from insertion order to
// traversal order of a default-constructed JDK HashMap or HashSet.
func JavaHashMapOrder(names []string) {
	JavaHashMapOrderWithCapacity(names, 16)
}

// JavaHashMapOrderWithCapacity follows new HashMap(initialSize), then put().
func JavaHashMapOrderWithCapacity(names []string, initialSize int) {
	javaHashMapOrder(names, initialSize, -1, false)
}

// JavaRoleMemberMapOrder takes distinct names in first-seen order.
// RangerRolesUtil uses computeIfAbsent, then visits the same role members
// again. Even if the final insertion crosses the load threshold, that next
// read grows the table before it is traversed.
func JavaRoleMemberMapOrder(names []string) {
	javaHashMapOrder(names, 16, -1, true)
}

// nullAt is the position of the single null key in a nullable set. Java uses
// hash zero for both null and "", while keeping those two keys distinct.
func javaHashMapOrder(names []string, initialSize, nullAt int, computeIfAbsent bool) int {
	return javaHashMapOrderBy(names, initialSize, nullAt, computeIfAbsent, JavaSpreadHash)
}

func javaHashMapOrderBy(names []string, initialSize, nullAt int, computeIfAbsent bool, hash func(string) uint32) int {
	if len(names) < 2 {
		return nullAt
	}
	capacity := 1
	for capacity < initialSize {
		capacity *= 2
	}
	table := make([]bucket, capacity)
	for i, name := range names {
		node := &entry{name: name, hash: int32(hash(name)), null: i == nullAt}
		b := &table[uint32(node.hash)&uint32(len(table)-1)]
		if b.root != nil {
			parent := b.insertTree(node)
			at := slices.Index(b.list, parent)
			b.list = slices.Insert(b.list, at+1, node)
			b.rootFirst()
		} else {
			// HashMap.putVal appends to a list. computeIfAbsent counts each
			// existing node, prepends the new node and treeifies one entry earlier.
			treeAt := 9
			if computeIfAbsent {
				b.list = slices.Insert(b.list, 0, node)
				treeAt = 8
			} else {
				b.list = append(b.list, node)
			}
			if len(b.list) >= treeAt {
				if len(table) < 64 {
					table = resize(table)
				} else {
					b.treeify()
				}
			}
		}
		if i+1 > len(table)*3/4 {
			table = resize(table)
		}
	}
	i := 0
	for _, b := range table {
		for _, node := range b.list {
			names[i] = node.name
			if node.null {
				nullAt = i
			}
			i++
		}
	}
	return nullAt
}

// JavaSpreadHash mixes String.hashCode() for the JDK's power-of-two hash tables.
func JavaSpreadHash(name string) uint32 {
	h := javaStringHash(name)
	return h ^ (h >> 16)
}

func javaStringHash(name string) uint32 {
	var h uint32
	for _, unit := range jtext.Units(name) {
		h = h*31 + uint32(unit)
	}
	return h
}

func resize(old []bucket) []bucket {
	next := make([]bucket, 2*len(old))
	for i, prev := range old {
		for _, node := range prev.list {
			index := i + int(uint32(node.hash)&uint32(len(old)))
			b := &next[index]
			b.list = append(b.list, node)
		}
		if prev.root == nil {
			continue
		}
		// HashMap.TreeNode.split preserves a tree if no nodes went into the
		// other half. Otherwise each sufficiently populated half is rebuilt.
		for _, idx := range []int{i, i + len(old)} {
			b := &next[idx]
			if len(b.list) <= 6 {
				continue
			}
			if len(b.list) == len(prev.list) {
				b.root = prev.root
			} else {
				b.treeify()
			}
		}
	}
	return next
}

func (b *bucket) treeify() {
	b.root = nil
	for _, n := range b.list {
		b.insertTree(n)
	}
	b.rootFirst()
}

func (b *bucket) rootFirst() {
	at := slices.Index(b.list, b.root)
	if at > 0 {
		copy(b.list[1:at+1], b.list[:at])
		b.list[0] = b.root
	}
}

func (b *bucket) insertTree(n *entry) *entry {
	n.parent, n.left, n.right = nil, nil, nil
	if b.root == nil {
		n.red = false
		b.root = n
		return nil
	}
	p := b.root
	for {
		dir := cmp.Compare(n.hash, p.hash)
		if dir == 0 {
			switch {
			case n.null:
				dir = -1
			case p.null:
				dir = 1
			default:
				dir = CompareJavaStrings(n.name, p.name)
			}
		}
		next := &p.right
		if dir <= 0 {
			next = &p.left
		}
		if *next == nil {
			*next = n
			n.parent = p
			n.red = true
			b.balance(n)
			return p
		}
		p = *next
	}
}

func (b *bucket) rotate(x *entry, left bool) {
	child, other := &x.right, &x.left
	if !left {
		child, other = other, child
	}
	y := *child
	inner := &y.left
	if !left {
		inner = &y.right
	}
	*child = *inner
	if *child != nil {
		(*child).parent = x
	}
	y.parent = x.parent
	if x.parent == nil {
		b.root = y
	} else if x.parent.left == x {
		x.parent.left = y
	} else {
		x.parent.right = y
	}
	*inner = x
	x.parent = y
}

func (b *bucket) balance(x *entry) {
	for x.parent != nil && x.parent.red {
		p := x.parent
		g := p.parent
		left := p == g.left
		uncle := g.left
		if left {
			uncle = g.right
		}
		if uncle != nil && uncle.red {
			p.red, uncle.red, g.red = false, false, true
			x = g
			continue
		}
		if left && x == p.right || !left && x == p.left {
			b.rotate(p, left)
			x, p = p, x
		}
		p.red = false
		g.red = true
		b.rotate(g, !left)
	}
	b.root.red = false
}
