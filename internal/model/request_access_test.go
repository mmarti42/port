package model

import "testing"

func TestRequestedAccessGroups(t *testing.T) {
	observed := map[string]bool{"select": true, "update": false}
	lookup := func(access string) (bool, bool) { permit, ok := observed[access]; return permit, ok }
	for _, tc := range []struct {
		name                string
		groups              [][]string
		ignore              []string
		origin              string
		allowed, determined bool
	}{
		{"one group permits", [][]string{{"update", "select"}}, nil, "select", true, true},
		{"every group must permit", [][]string{{"select"}, {"update"}}, nil, "update", false, true},
		{"undecided group", [][]string{{"select"}, {"insert"}}, nil, "", false, false},
		{"unresolved group ignored", [][]string{{"select"}, {"insert"}}, []string{"insert"}, "select", true, true},
		{"all unresolved ignored", [][]string{{"insert"}}, []string{"insert"}, "", true, true},
		{"exemption must cover entire group", [][]string{{"insert", "update"}}, []string{"insert"}, "", false, false},
		{"later definitive deny", [][]string{{"insert"}, {"update"}}, nil, "update", false, true},
		{"empty group requires nonempty exemption set", [][]string{{}}, nil, "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := AccessRequest{AccessType: "select", Context: map[string]any{"ALLACCESSTYPES": []string{"select", "update", "insert"}, "ALLACCESSTYPEGROUPS": tc.groups, "IGNOREIFNOTDENIEDACCESSTYPES": tc.ignore}}
			q, err := req.RequestedAccess(nil)
			if err != nil {
				t.Fatal(err)
			}
			from, allowed, determined := q.CompositeResult(lookup)
			if from != tc.origin || allowed != tc.allowed || determined != tc.determined {
				t.Fatalf("got (%q, %t, %t), want (%q, %t, %t)", from, allowed, determined, tc.origin, tc.allowed, tc.determined)
			}
		})
	}
	req := AccessRequest{AccessType: "select", Context: map[string]any{"ALLACCESSTYPEGROUPS": []any{[]any{"select"}}}}
	if _, err := req.RequestedAccess(nil); err == nil {
		t.Fatal("Java requires an actual Set<Set<String>> for access groups")
	}
}
