package model

import (
	"fmt"
	"slices"
)

// RequestedAccess mirrors RangerAccessRequestUtil's per-request access sets.
// _any replaces ALLACCESSTYPES with the service's own ordered access list.
type RequestedAccess struct {
	Types              []string
	Groups             [][]string
	IgnoreUnlessDenied []string
	Any                bool
}

func (r AccessRequest) RequestedAccess(serviceAccess []string) (RequestedAccess, error) {
	var out RequestedAccess
	var err error
	if flag := r.Context["ISANYACCESS"]; flag != nil {
		var ok bool
		out.Any, ok = flag.(bool)
		if !ok {
			return out, fmt.Errorf("ISANYACCESS requires a boolean")
		}
	}
	if r.IsAny() {
		out.Types = serviceAccess
		out.Any = true
		if !r.IgnoreDescendantDeny() {
			for _, access := range serviceAccess {
				out.Groups = append(out.Groups, []string{access})
			}
		}
	} else {
		out.Types, err = requestStringSet(r.Context["ALLACCESSTYPES"])
		if err != nil {
			return out, err
		}
		if out.Types == nil {
			out.Types = []string{r.AccessType}
		}
	}
	out.IgnoreUnlessDenied, err = requestStringSet(r.Context["IGNOREIFNOTDENIEDACCESSTYPES"])
	if err != nil {
		return out, err
	}
	if v := r.Context["ALLACCESSTYPEGROUPS"]; len(out.Groups) == 0 && v != nil {
		// The native Java API expects a Set<Set<String>>, not an arbitrary JSON list.
		var ok bool
		out.Groups, ok = v.([][]string)
		if !ok {
			return out, fmt.Errorf("ALLACCESSTYPEGROUPS requires native access groups")
		}
	}
	return out, nil
}

func requestStringSet(v any) ([]string, error) {
	var names []string
	switch values := v.(type) {
	case []any:
		names = make([]string, 0, len(values))
		for _, v := range values {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("Ranger access lists require strings")
			}
			names = append(names, s)
		}
	case []string:
		names = append([]string{}, values...)
	default:
		// getAllRequestedAccessTypes falls back to the request's accessType for
		// values other than Java List/Set.
		return nil, nil
	}
	slices.SortFunc(names, CompareJavaStrings)
	return slices.Compact(names), nil
}

// CompositeResult ports deriveAccessResultFromGroup/getCompositeAccessResult.
// The origin is the access whose result Ranger copies, or an empty string for
// an implicit allow when every unresolved group may be ignored unless denied.
func (q RequestedAccess) CompositeResult(lookup func(string) (allowed, decided bool)) (origin string, allowed, decided bool) {
	groups := q.Groups
	if len(groups) == 0 {
		groups = [][]string{q.Types}
	}
	allSatisfied := true
	for _, group := range groups {
		var deniedBy string
		complete, granted := true, false
		for _, access := range group {
			permit, found := lookup(access)
			if !found {
				complete = false
				continue
			}
			if permit {
				if origin == "" {
					origin = access
				}
				granted = true
				break
			}
			if deniedBy == "" {
				deniedBy = access
			}
		}
		if granted {
			continue
		}
		if complete && deniedBy != "" {
			return deniedBy, false, true
		}
		// The Java guard requires a nonempty exemption set before containsAll,
		// even for the empty group.
		if len(q.IgnoreUnlessDenied) == 0 {
			allSatisfied = false
			continue
		}
		for _, access := range group {
			if !slices.Contains(q.IgnoreUnlessDenied, access) {
				allSatisfied = false
				break
			}
		}
	}
	if !allSatisfied {
		return "", false, false
	}
	return origin, true, true
}
