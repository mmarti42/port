package auditfilter

import (
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestOrderedFilters(t *testing.T) {
	config := `[{'users':["O'Reilly"],'actions':['quote "table"'],'isAudited':false},
		{'resources':{'database':{'values':['audit_*']}},'groups':['public'],'isAudited':true},
		{'accessResult':'DENIED','isAudited':true}]`
	def := model.ServiceDef{Resources: []model.ResourceDef{{Name: "database"}}}
	f, err := Compile(def, map[string]*string{ConfigKey: &config})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		db, user, action    string
		allowed, determined bool
		want                string
	}{
		{"audit_sales", "O'Reilly", `quote "table"`, true, true, "no"},
		{"audit_sales", "alice", "read", true, true, "yes"},
		{"sales", "alice", "read", false, true, "yes"},
		{"sales", "alice", "read", false, false, "unset"},
	} {
		req := model.AccessRequest{AccessType: "select", User: tc.user, Action: tc.action, Resource: model.AccessResource{Elements: map[string]string{"database": tc.db}}}
		got, err := f.Resource(req, model.AccessResult{IsAllowed: tc.allowed, IsAccessDetermined: tc.determined})
		if err != nil {
			t.Fatal(err)
		}
		s := "unset"
		if got != nil {
			s = "no"
			if *got {
				s = "yes"
			}
		}
		if s != tc.want {
			t.Errorf("%+v: got %s", tc, s)
		}
	}
}

func TestFilterOnlyAppliesWithMatchingTag(t *testing.T) {
	config := `[{'accessResult':'DENIED','resources':{'tag':{'values':['EXPIRES_ON']}},'isAudited':true}]`
	f, err := Compile(model.ServiceDef{Resources: []model.ResourceDef{{Name: "tag"}}}, map[string]*string{ConfigKey: &config})
	if err != nil {
		t.Fatal(err)
	}
	req := model.AccessRequest{AccessType: "select"}
	for _, tc := range []struct {
		name, match string
		expected    bool
	}{
		{"EXPIRES_ON", "SELF", true}, {"EXPIRES_ON", "ANCESTOR", true}, {"OTHER", "SELF", false}, {"EXPIRES_ON", "DESCENDANT", false},
	} {
		got, err := f.Tags(req, model.AccessResult{IsAccessDetermined: true}, []model.TagForEval{{Type: tc.name, MatchType: tc.match}})
		if err != nil || (got != nil && *got) != tc.expected {
			t.Errorf("%+v: %v, %v", tc, got, err)
		}
	}
}
