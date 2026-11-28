package securityzone

import (
	"reflect"
	"slices"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/snapshot"
)

func TestApacheSecurityZoneMatcher(t *testing.T) {
	// This is TestRangerSecurityZoneMatcher#testZoneMatcher's exact resource
	// hierarchy, four zone selectors, and eight assertions from Ranger 2.9.0.
	def := model.ServiceDef{Name: "hive", Resources: []model.ResourceDef{
		{Name: "database"}, {Name: "table", Parent: "database"}, {Name: "column", Parent: "table"},
	}}
	zones := map[string]*snapshot.SecurityZoneInfo{
		"z1": {Resources: []map[string][]string{{"database": {"db1"}}}},
		"z2": {Resources: []map[string][]string{{"database": {"db2"}}}},
		"z3": {Resources: []map[string][]string{{"database": {"db3"}, "table": {"test_*"}}}},
		"z4": {Resources: []map[string][]string{{"database": {"db3"}, "table": {"user_*"}}}},
	}
	matcher, err := New(def, zones)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		database, table string
		want            []string
	}{
		{"db1", "tbl1", []string{"z1"}},
		{"db2", "tbl1", []string{"z2"}},
		{"db3", "test_1", []string{"z3"}},
		{"db3", "test_2", []string{"z3"}},
		{"db3", "orders", nil},
		{"db3", "user_1", []string{"z4"}},
		{"db3", "user_2", []string{"z4"}},
		{"db3", "", []string{"", "z3", "z4"}},
	} {
		resource := model.AccessResource{Elements: map[string]string{"database": test.database}}
		if test.table != "" {
			resource.Elements["table"] = test.table
		}
		got, err := matcher.ZonesForResourceAndChildren(resource)
		if err != nil {
			t.Fatal(err)
		}
		assertZones(t, got, test.want)
	}
}

func TestZonePlanAndAssociation(t *testing.T) {
	associated := true
	def := model.ServiceDef{Name: "greenplum", Resources: []model.ResourceDef{{Name: "database"}, {Name: "schema", Parent: "database"}, {Name: "table", Parent: "schema"}}}
	zones := map[string]*snapshot.SecurityZoneInfo{
		"orders": {ZoneName: "redundant-name-is-not-authoritative", Resources: []map[string][]string{{"database": {"analytics"}, "schema": {"public"}, "table": {"order_*"}}}, ContainsAssociatedTagService: &associated},
		"other":  {Resources: []map[string][]string{{"database": {"analytics"}, "schema": {"public"}, "table": {"other_*"}}}},
	}
	matcher, err := New(def, zones)
	if err != nil {
		t.Fatal(err)
	}
	if !matcher.HasTagService("orders") || matcher.HasTagService("other") || matcher.HasTagService("") {
		t.Fatal("incorrect tag-service association")
	}
	for _, test := range []struct {
		name, access, scope string
		elements            map[string]string
		primary, fallback   []string
	}{
		{"self", "select", "", map[string]string{"database": "analytics", "schema": "public", "table": "order_1"}, []string{"orders"}, nil},
		{"parent-concrete", "select", "", map[string]string{"database": "analytics", "schema": "public"}, []string{""}, nil},
		{"parent-concrete-scope", "select", "SELF_OR_DESCENDANTS", map[string]string{"database": "analytics", "schema": "public"}, []string{""}, nil},
		{"parent-any", "_any", "", map[string]string{"database": "analytics", "schema": "public"}, []string{"", "orders", "other"}, nil},
		{"no-match", "select", "", map[string]string{"database": "archive"}, []string{""}, nil},
		{"empty-any", "_any", "", nil, []string{""}, []string{"orders", "other"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan, err := matcher.Plan(model.AccessRequest{AccessType: test.access, ResourceMatchingScope: test.scope, Resource: model.AccessResource{Elements: test.elements}})
			if err != nil {
				t.Fatal(err)
			}
			assertZones(t, plan.Primary, test.primary)
			assertZones(t, plan.Fallback, test.fallback)
		})
	}
	// Snapshot maps and returned names can be reused or changed by the caller.
	zones["orders"].Resources[0]["database"][0] = "changed"
	names := matcher.Names()
	names[0] = "changed"
	got, err := matcher.ZonesForResourceAndChildren(model.AccessResource{Elements: map[string]string{"database": "analytics", "schema": "public", "table": "order_2"}})
	if err != nil {
		t.Fatal(err)
	}
	assertZones(t, got, []string{"orders"})
	if slices.Contains(matcher.Names(), "changed") {
		t.Fatal("returned name slice changed matcher")
	}
}

func TestZoneMatcherValidation(t *testing.T) {
	def := model.ServiceDef{Resources: []model.ResourceDef{{Name: "database"}}}
	for _, zones := range []map[string]*snapshot.SecurityZoneInfo{{"": {}}, {"zone": nil}} {
		if _, err := New(def, zones); err == nil {
			t.Fatalf("accepted invalid zones: %v", zones)
		}
	}
	matcher, err := New(def, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := matcher.Plan(model.AccessRequest{ResourceMatchingScope: "INVALID"}); err == nil {
		t.Fatal("accepted unknown matching scope")
	}
}

func TestWildcardDescendantsAreEntirelyZoned(t *testing.T) {
	def := model.ServiceDef{Resources: []model.ResourceDef{{Name: "database"}, {Name: "table", Parent: "database"}}}
	matcher, err := New(def, map[string]*snapshot.SecurityZoneInfo{
		"all_tables": {Resources: []map[string][]string{{"database": {"analytics"}, "table": {"*"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	resource := model.AccessResource{Elements: map[string]string{"database": "analytics"}}
	got, err := matcher.ZonesForResourceAndChildren(resource)
	if err != nil {
		t.Fatal(err)
	}
	// SELF_AND_ALL_DESCENDANTS must not insert the default repository.
	assertZones(t, got, []string{"all_tables"})
	plan, err := matcher.Plan(model.AccessRequest{AccessType: "select", Resource: resource})
	if err != nil {
		t.Fatal(err)
	}
	assertZones(t, plan.Primary, []string{"all_tables"})
}

func assertZones(t *testing.T, got, want []string) {
	t.Helper()
	got = slices.Clone(got)
	want = slices.Clone(want)
	slices.Sort(got)
	slices.Sort(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("zones=%v want=%v", got, want)
	}
}
