package model

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"iter"
	"math"
	"math/big"
	"slices"
	"sync"
)

type RoleReader int

const (
	EmbeddedRoleReader RoleReader = iota + 1 // EmbeddedResourcePolicySource reads into a LinkedHashSet with Gson.
	AdminRoleReader                          // RangerAdminRESTClient uses JsonUtilsV2 and a HashSet.
)

type roleUserMapping struct {
	users []string
	roles map[string][]string
}

// ParseRetrievedRoles retains the source reader only on this decoded delivery.
// Standalone DTOs and re-encoded cache snapshots cannot attest which set was read.
func ParseRetrievedRoles(raw []byte, reader RoleReader) (*RangerRoles, error) {
	doc, err := ParseRangerRoles(raw)
	if err != nil {
		return nil, err
	}
	if err := decodeRoleOptionNumbers(raw, doc.RangerRoles, reader); err != nil {
		return nil, err
	}
	var packet struct {
		RangerRoles []struct{ Users, Groups, Roles json.RawMessage }
	}
	if err := json.Unmarshal(raw, &packet); err != nil {
		return doc, nil
	}
	for _, r := range packet.RangerRoles {
		for _, members := range []json.RawMessage{r.Users, r.Groups, r.Roles} {
			if bytes.Equal(bytes.TrimSpace(members), []byte("null")) {
				// Gson bypasses the Java setter for explicit null lists.
				return doc, nil
			}
		}
	}
	// Role order is used only by configured MultiSource role enrichers.
	doc.retrievedUsers = sync.OnceValue(func() *roleUserMapping { return materializeRoleUsers(doc.RangerRoles, reader) })
	return doc, nil
}

// OrderedRoleUsers returns the iteration order of RangerRolesUtil's map and of
// each user's role-name set. A missing sequence leaves the retriever's
// reader-independent reconstruction in effect.
func (r *RangerRoles) OrderedRoleUsers() iter.Seq2[string, []string] {
	if r.retrievedUsers == nil {
		return nil
	}
	m := r.retrievedUsers()
	if m == nil {
		return nil
	}
	return func(yield func(string, []string) bool) {
		for _, user := range m.users {
			if !yield(user, m.roles[user]) {
				return
			}
		}
	}
}

func materializeRoleUsers(roles []Role, reader RoleReader) *roleUserMapping {
	if reader != EmbeddedRoleReader && reader != AdminRoleReader {
		return nil
	}
	byName := make(map[string]*Role, len(roles))
	hashes := make(map[string]uint32, len(roles))
	outer := make([]string, 0, len(roles))
	for i := range roles {
		r := &roles[i]
		h, ok := rangerRoleHash(r, reader)
		if !ok || r.Name == "" || byName[r.Name] != nil {
			return nil
		}
		byName[r.Name], hashes[r.Name] = r, h^(h>>16)
		outer = append(outer, r.Name)
	}
	if reader == AdminRoleReader && !sortRoleSet(outer, hashes) {
		return nil
	}
	result := &roleUserMapping{roles: make(map[string][]string)}
	for _, root := range outer {
		seen := map[string]bool{root: true}
		contained := []string{root}
		var visit func(string)
		visit = func(name string) {
			for _, child := range byName[name].Roles {
				if byName[child.Name] != nil && !seen[child.Name] {
					seen[child.Name] = true
					contained = append(contained, child.Name)
					visit(child.Name)
				}
			}
		}
		visit(root)
		if !sortRoleSet(contained, hashes) {
			return nil
		}
		// buildMap visits the root's own members first, then includes the
		// root again while traversing its HashSet of contained roles.
		assigned := make(map[string]bool)
		for _, name := range slices.Insert(contained, 0, root) {
			for _, member := range byName[name].Users {
				user := member.Name
				if user == "" || assigned[user] {
					continue
				}
				if result.roles[user] == nil {
					result.users = append(result.users, user)
				}
				result.roles[user] = append(result.roles[user], root)
				assigned[user] = true
			}
		}
	}
	JavaRoleMemberMapOrder(result.users)
	for _, grants := range result.roles {
		JavaHashMapOrder(grants)
	}
	return result
}

func sortRoleSet(names []string, hashes map[string]uint32) bool {
	// RangerRole is not Comparable. A treeified HashSet bucket can use
	// System.identityHashCode to order tied hashes, which JSON cannot carry.
	var initial [16]int
	var tied [16]bool
	seen := make(map[uint32]bool)
	for _, name := range names {
		h := hashes[name]
		tied[h&15] = tied[h&15] || seen[h]
		seen[h] = true
		initial[h&15]++
	}
	for i, count := range initial {
		if count >= 9 && tied[i] {
			return false
		}
	}
	javaHashMapOrderBy(names, 16, -1, false, func(name string) uint32 { return hashes[name] })
	return true
}

func rangerRoleHash(role *Role, reader RoleReader) (uint32, bool) {
	h := (31+javaStringHash(role.Name))*31 + javaStringHash(role.Description)
	var options uint32
	for key, raw := range role.Options {
		v, err := parseJavaValue(raw, reader == EmbeddedRoleReader)
		if err != nil {
			return 0, false
		}
		value, ok := roleOptionHash(v)
		if !ok {
			return 0, false
		}
		options += javaStringHash(key) ^ value
	}
	h = h*31 + options
	for _, members := range [][]RoleMember{role.Users, role.Groups, role.Roles} {
		list := uint32(1)
		for _, member := range members {
			if member.Name == "" {
				return 0, false
			}
			admin := uint32(1237)
			if member.IsAdmin {
				admin = 1231
			}
			list = list*31 + (31+javaStringHash(member.Name))*31 + admin
		}
		h = h*31 + list
	}
	return h, true
}

func roleOptionHash(v any) (uint32, bool) {
	switch x := v.(type) {
	case nil:
		return 0, true
	case bool:
		if x {
			return 1231, true
		}
		return 1237, true
	case string:
		return javaStringHash(x), true
	case json.Number:
		if n, err := x.Int64(); err == nil {
			if n >= math.MinInt32 && n <= math.MaxInt32 {
				return uint32(n), true
			}
			return uint32(uint64(n) ^ uint64(n)>>32), true
		}
		n, ok := new(big.Int).SetString(string(x), 10)
		if !ok {
			return 0, false
		}
		// BigInteger.hashCode folds unsigned 32-bit magnitude words from
		// most to least significant, then applies the sign.
		magnitude := n.FillBytes(make([]byte, 4*((n.BitLen()+31)/32)))
		var h uint32
		for i := 0; i < len(magnitude); i += 4 {
			h = h*31 + binary.BigEndian.Uint32(magnitude[i:])
		}
		if n.Sign() < 0 {
			h = -h
		}
		return h, true
	case javaDouble:
		bits := math.Float64bits(float64(x))
		return uint32(bits ^ bits>>32), true
	case []any:
		h := uint32(1)
		for _, value := range x {
			part, ok := roleOptionHash(value)
			if !ok {
				return 0, false
			}
			h = h*31 + part
		}
		return h, true
	case javaObjectValue:
		var h uint32
		for k, value := range x.fields {
			part, ok := roleOptionHash(value)
			if !ok {
				return 0, false
			}
			h += javaStringHash(k) ^ part
		}
		return h, true
	}
	return 0, false
}
