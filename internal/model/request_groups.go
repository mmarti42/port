package model

// GroupArrayNames returns the non-null portion of the request's Java Set in
// iteration order. Public JSON starts with Jackson's default HashSet. Some
// preprocessors install a different set with its own capacity and order.
func (r *AccessRequest) GroupArrayNames() []string {
	if r.NullUserGroup || r.UserGroupsInSetOrder {
		return r.UserGroups
	}
	return JavaStringSet(r.UserGroups, 16)
}

func JavaStringSet(names []string, initialCapacity int) []string {
	result := make([]string, 0, len(names))
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if !seen[name] {
			result = append(result, name)
			seen[name] = true
		}
	}
	JavaHashMapOrderWithCapacity(result, initialCapacity)
	return result
}

// DecodeGroupNames keeps the Java Set's null member distinct from a real
// empty group name. Neither a policy nor a role named "" should match null.
func DecodeGroupNames[T ~string](raw []*T) (names []string, nullAt int) {
	if raw == nil {
		return nil, -1
	}
	nullAt = -1
	names = make([]string, 0, len(raw))
	for _, name := range raw {
		if name == nil {
			if nullAt < 0 {
				nullAt = len(names)
			}
			continue
		}
		names = append(names, string(*name))
	}
	if nullAt >= 0 {
		return orderNullableGroups(names, nullAt, 16)
	}
	return names, -1
}

// MergeNullableGroups follows new HashSet<>(requestGroups), then
// addAll(rangerGroups). Keep the raw Set order for ctx.getUserGroups().toArray().
func (r *AccessRequest) MergeNullableGroups(groups []string) {
	// HashSet(Collection) includes the null key in its initial capacity.
	size := max(16, (len(r.UserGroups)+1)*4/3+1)
	r.UserGroups, r.NullGroupAt = orderNullableGroups(append(r.UserGroups, groups...), r.NullGroupAt, size)
}

func orderNullableGroups(names []string, nullAt, capacity int) ([]string, int) {
	ordered := make([]string, 0, len(names)+1)
	seen := make(map[string]bool, len(names))
	nullKey := -1
	for i := 0; i <= len(names); i++ {
		if i == nullAt {
			nullKey = len(ordered)
			ordered = append(ordered, "")
		}
		if i < len(names) && !seen[names[i]] {
			ordered = append(ordered, names[i])
			seen[names[i]] = true
		}
	}
	nullKey = javaHashMapOrder(ordered, capacity, nullKey, false)
	copy(ordered[nullKey:], ordered[nullKey+1:])
	return ordered[:len(ordered)-1], nullKey
}
