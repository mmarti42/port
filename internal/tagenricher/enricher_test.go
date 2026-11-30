package tagenricher

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/model"
)

func TestApacheHiveTagEnricher(t *testing.T) {
	data, err := os.ReadFile("../../testdata/apache/contextenricher/test_tagenricher_hive.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		model.ServiceTags
		ServiceDef model.ServiceDef `json:"serviceDef"`
		Tests      []struct {
			Name       string               `json:"name"`
			Resource   model.AccessResource `json:"resource"`
			AccessType string               `json:"accessType"`
			Result     []model.Tag          `json:"result"`
		} `json:"tests"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	enricher, err := New(fixture.ServiceDef, &fixture.ServiceTags)
	if err != nil {
		t.Fatal(err)
	}
	if len(fixture.Tests) != 10 {
		t.Fatalf("upstream requests = %d", len(fixture.Tests))
	}
	for _, test := range fixture.Tests {
		t.Run(test.Name, func(t *testing.T) {
			got, err := enricher.Enrich(model.AccessRequest{User: "testUser", Resource: test.Resource, AccessType: test.AccessType})
			if err != nil {
				t.Fatal(err)
			}
			var actual, expected []string
			for _, tag := range got {
				actual = append(actual, tag.Type)
			}
			for _, tag := range test.Result {
				expected = append(expected, tag.Type)
			}
			slices.Sort(actual)
			slices.Sort(expected)
			if !slices.Equal(actual, expected) {
				t.Fatalf("tag types = %v, want %v", actual, expected)
			}
		})
	}
}

func TestTagRelationships(t *testing.T) {
	def := greenplumDef()
	tags := &model.ServiceTags{
		ServiceName: "gp_dev",
		Tags: map[int64]model.Tag{
			1: {Type: "DB"}, 2: {Type: "TABLE"}, 3: {Type: "ALL_TABLES"},
		},
		ServiceResources: []model.ServiceResource{
			taggedResource(1, "analytics"),
			taggedResource(2, "analytics", "public", "orders"),
			taggedResource(3, "analytics", "public", "*"),
		},
		ResourceToTagIDs: map[int64][]int64{1: {1}, 2: {2}, 3: {3}},
	}
	enricher, err := New(def, tags)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, access, scope string
		resource            []string
		want                []string
	}{
		{"table-self", "select", "", []string{"analytics", "public", "orders"}, []string{"DB:ANCESTOR", "TABLE:SELF", "ALL_TABLES:SELF"}},
		{"ancestor-only", "select", "", []string{"analytics", "private", "other"}, []string{"DB:ANCESTOR"}},
		{"schema-self", "select", "", []string{"analytics", "public"}, []string{"DB:ANCESTOR", "ALL_TABLES:SELF_AND_ALL_DESCENDANTS"}},
		{"schema-any", "_any", "", []string{"analytics", "public"}, []string{"DB:ANCESTOR", "TABLE:DESCENDANT", "ALL_TABLES:SELF_AND_ALL_DESCENDANTS"}},
		{"schema-scope", "select", "SELF_OR_DESCENDANTS", []string{"analytics", "public"}, []string{"DB:ANCESTOR", "TABLE:DESCENDANT", "ALL_TABLES:SELF_AND_ALL_DESCENDANTS"}},
		{"database-self", "select", "", []string{"analytics"}, []string{"DB:SELF"}},
		{"database-any", "", "", []string{"analytics"}, []string{"DB:SELF", "TABLE:DESCENDANT", "ALL_TABLES:DESCENDANT"}},
		{"other-database", "_any", "", []string{"other"}, nil},
		{"empty-any", "_any", "", nil, []string{"DB:DESCENDANT", "TABLE:DESCENDANT", "ALL_TABLES:DESCENDANT"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := enricher.Enrich(model.AccessRequest{User: "alice", AccessType: test.access, ResourceMatchingScope: test.scope, Resource: requestResource(test.resource...)})
			if err != nil {
				t.Fatal(err)
			}
			assertTagMatches(t, got, test.want)
		})
	}
}

func TestTagValidityAndLegacyOption(t *testing.T) {
	period := model.ValiditySchedule{StartTime: "2026/01/05 10:00:00", EndTime: "2026/01/05 12:00:00", TimeZone: "UTC"}
	legacy, _ := json.Marshal([]model.ValiditySchedule{period})
	legacyOption, _ := json.Marshal(string(legacy))
	second := model.ValiditySchedule{StartTime: "2026/01/05 14:00:00", EndTime: "2026/01/05 15:00:00", TimeZone: "UTC"}
	tags := &model.ServiceTags{
		Tags: map[int64]model.Tag{
			1: {Type: "WINDOW", ValidityPeriods: []model.ValiditySchedule{period, second}},
			2: {Type: "LEGACY", Options: map[string]json.RawMessage{"TAG_VALIDITY_PERIODS": legacyOption}},
			3: {Type: "ALWAYS"},
			4: {Type: "UNASSOCIATED", ValidityPeriods: []model.ValiditySchedule{period}},
		},
		ServiceResources: []model.ServiceResource{taggedResource(1, "analytics", "public", "orders")},
		ResourceToTagIDs: map[int64][]int64{1: {1, 2, 3}},
	}
	enricher, err := New(greenplumDef(), tags)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		at   string
		want []string
	}{
		{"2026-01-05T09:59:59.999Z", []string{"ALWAYS:SELF"}},
		{"2026-01-05T10:00:00Z", []string{"WINDOW:SELF", "LEGACY:SELF", "ALWAYS:SELF"}},
		{"2026-01-05T12:00:00Z", []string{"WINDOW:SELF", "LEGACY:SELF", "ALWAYS:SELF"}},
		{"2026-01-05T12:00:00.001Z", []string{"ALWAYS:SELF"}},
		{"2026-01-05T14:30:00Z", []string{"WINDOW:SELF", "ALWAYS:SELF"}},
	} {
		t.Run(test.at, func(t *testing.T) {
			at, _ := time.Parse(time.RFC3339Nano, test.at)
			got, err := enricher.Enrich(model.AccessRequest{AccessType: "select", AccessTime: &model.AccessTime{Time: at}, Resource: requestResource("analytics", "public", "orders")})
			if err != nil {
				t.Fatal(err)
			}
			assertTagMatches(t, got, test.want)
		})
	}
	// This is an intentional Java special case: neither expiry nor resource
	// association narrows the tags for an empty resource and any access.
	at, _ := time.Parse(time.RFC3339, "2030-01-01T00:00:00Z")
	got, err := enricher.Enrich(model.AccessRequest{AccessType: "_any", AccessTime: &model.AccessTime{Time: at}})
	if err != nil {
		t.Fatal(err)
	}
	assertTagMatches(t, got, []string{"WINDOW:DESCENDANT", "LEGACY:DESCENDANT", "ALWAYS:DESCENDANT", "UNASSOCIATED:DESCENDANT"})
}

func TestRealServiceTagsJSON(t *testing.T) {
	const document = `{
	  "op":"add_or_update","serviceName":"gp_dev","tagVersion":42,"tagDefinitions":{"7":{"id":7,"name":"PII"}},
	  "tags":{"20":{"id":20,"guid":"tag-guid","type":"PII","owner":0,"attributes":{"classification":"restricted"},"validityPeriods":[{"startTime":"2026/01/01 00:00:00","endTime":"2026/12/31 23:59:59","timeZone":"UTC"}]}},
	  "serviceResources":[{"id":100,"guid":"resource-guid","serviceName":"gp_dev","resourceElements":{"database":{"values":["analytics"]},"schema":{"values":["public"]},"table":{"values":["orders"]}},"ownerUser":"alice","resourceSignature":"abc","additionalInfo":{"source":"atlas"}}],
	  "resourceToTagIds":{"100":[20,999]},"isDelta":false,"tagsChangeExtent":"ALL","isTagsDeduped":true
	}`
	tags, err := model.ParseServiceTags([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	enricher, err := New(greenplumDef(), tags)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	got, err := enricher.Enrich(model.AccessRequest{AccessType: "select", AccessTime: &model.AccessTime{Time: at}, Resource: requestResource("analytics", "public", "orders")})
	if err != nil || len(got) != 1 || got[0].Type != "PII" || got[0].Attributes["classification"] != "restricted" || got[0].MatchType != "SELF" {
		t.Fatalf("tags = %+v, error = %v", got, err)
	}
}

func TestTagValidityRecurrence(t *testing.T) {
	// Recurrences use the plugin's system timezone, while timeZone adjusts
	// the absolute bounds. This follows RangerValidityScheduleEvaluator.
	period := model.ValiditySchedule{
		StartTime: "2026/01/01 00:00:00", EndTime: "2026/12/31 23:59:59", TimeZone: "UTC",
		Recurrences: []model.ValidityRecurrence{{
			Schedule: &model.RecurrenceSchedule{Minute: "0", Hour: "10", DayOfWeek: "2-6", Month: "*", Year: "*"},
			Interval: &model.ValidityInterval{Hours: 1},
		}},
	}
	tags := &model.ServiceTags{
		Tags:             map[int64]model.Tag{1: {Type: "BUSINESS", ValidityPeriods: []model.ValiditySchedule{period}}},
		ServiceResources: []model.ServiceResource{taggedResource(1, "analytics")},
		ResourceToTagIDs: map[int64][]int64{1: {1}},
	}
	enricher, err := New(greenplumDef(), tags)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		day, hour, minute int
		want              bool
	}{
		{5, 10, 0, true}, {5, 11, 0, true}, {5, 11, 1, false}, {5, 9, 59, false}, {4, 10, 30, false},
	} {
		at := time.Date(2026, 1, test.day, test.hour, test.minute, 0, 0, time.Local)
		got, err := enricher.Enrich(model.AccessRequest{AccessType: "select", Resource: requestResource("analytics"), AccessTime: &model.AccessTime{Time: at}})
		if err != nil || (len(got) != 0) != test.want {
			t.Fatalf("at %s: tags=%+v error=%v", at, got, err)
		}
	}
}

func TestResourceMatchersAndInvalidHierarchies(t *testing.T) {
	tags := &model.ServiceTags{
		Tags: map[int64]model.Tag{1: {Type: "TAG"}},
		ServiceResources: []model.ServiceResource{
			taggedResource(1, "analytics", "pub?ic", "order*"),
			{ModelObject: model.ModelObject{ID: int64ptr(2)}, ResourceElements: map[string]model.PolicyResource{"table": {Values: []string{"orders"}}}},
			{ModelObject: model.ModelObject{ID: int64ptr(3)}, ResourceElements: map[string]model.PolicyResource{"unknown": {Values: []string{"orders"}}}},
		},
		ResourceToTagIDs: map[int64][]int64{1: {1}, 2: {1}, 3: {1}},
	}
	enricher, err := New(greenplumDef(), tags)
	if err != nil {
		t.Fatal(err)
	}
	got, err := enricher.Enrich(model.AccessRequest{AccessType: "select", Resource: requestResource("ANALYTICS", "PUBLIC", "ORDERS_2026")})
	if err != nil {
		t.Fatal(err)
	}
	assertTagMatches(t, got, []string{"TAG:SELF"})
	for _, request := range []model.AccessResource{
		requestResource("analytics", "public", "customers"),
		{Elements: map[string]string{"table": "orders"}},
		{Elements: map[string]string{"unknown": "orders"}},
	} {
		got, err := enricher.Enrich(model.AccessRequest{AccessType: "select", Resource: request})
		if err != nil || len(got) != 0 {
			t.Fatalf("request %+v: tags=%+v, error=%v", request, got, err)
		}
	}
	// The full snapshot and its input resources must remain untouched.
	if len(tags.ServiceResources) != 3 || len(tags.ResourceToTagIDs) != 3 {
		t.Fatal("compilation modified the input snapshot")
	}
}

func TestDefaultMatcherOptions(t *testing.T) {
	for _, test := range []struct {
		name          string
		options       model.StringOptions
		policy, value string
		excludes      bool
		want          bool
	}{
		{"wildcards", nil, "a?c*", "Abcde", false, true},
		{"case", model.StringOptions{"ignoreCase": "false"}, "abc", "ABC", false, false},
		{"literal-star", model.StringOptions{"wildCard": "false"}, "a*", "abc", false, false},
		{"literal-star-exact", model.StringOptions{"wildCard": "false"}, "a*", "a*", false, true},
		{"quoted", model.StringOptions{"quotedCaseSensitive": "true"}, `"Abc"`, `"ABC"`, false, false},
		{"unquoted", model.StringOptions{"quotedCaseSensitive": "true"}, "Abc", "ABC", false, true},
		{"except-matching", nil, "abc", "abc", true, false},
		{"except-other", nil, "abc", "other", true, true},
		{"except-all-request", nil, "abc", "*", true, false},
		{"all-excluded", nil, "*", "abc", true, false},
		{"any-pattern", nil, "***", "abc", false, true},
		{"empty-pattern", nil, "", "abc", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			def := model.ServiceDef{Resources: []model.ResourceDef{{Name: "field", MatcherOptions: test.options}}}
			schema, err := newResourceSchema(def)
			if err != nil {
				t.Fatal(err)
			}
			matcher, _, err := schema.elements.CompileResourceSelector("field", model.PolicyResource{Values: []string{test.policy}, IsExcludes: test.excludes})
			if err != nil {
				t.Fatal(err)
			}
			matched, err := matcher.Matches(test.value, model.AccessRequest{})
			if err != nil || matched != test.want {
				t.Fatalf("matches=%t, want=%t, error=%v", matched, test.want, err)
			}
		})
	}
}

func TestTagDeduplicationAndOwnership(t *testing.T) {
	tags := &model.ServiceTags{
		Tags: map[int64]model.Tag{
			1: {Type: "PII", Attributes: map[string]string{"level": "secret"}},
			2: {Type: "PII", Attributes: map[string]string{"level": "secret"}},
			3: {Type: "PII", Attributes: map[string]string{"level": "public"}},
		},
		ServiceResources: []model.ServiceResource{taggedResource(1, "analytics"), taggedResource(2, "analytics", "public", "orders")},
		ResourceToTagIDs: map[int64][]int64{1: {1, 2, 3}, 2: {1, 2, 3}},
	}
	enricher, err := New(greenplumDef(), tags)
	if err != nil {
		t.Fatal(err)
	}
	tags.Tags[1].Attributes["level"] = "changed-input"
	tags.ResourceToTagIDs[1][0] = 999
	request := model.AccessRequest{AccessType: "select", Resource: requestResource("analytics", "public", "orders")}
	got, err := enricher.Enrich(request)
	if err != nil || len(got) != 4 {
		t.Fatalf("tags=%+v error=%v", got, err)
	}
	got[0].Attributes["level"] = "changed-output"
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				result, err := enricher.Enrich(request)
				if err != nil || len(result) != 4 {
					t.Errorf("tags=%+v error=%v", result, err)
					return
				}
				for _, tag := range result {
					if strings.HasPrefix(tag.Attributes["level"], "changed") {
						t.Error("mutable caller data escaped into compiled tags")
						return
					}
				}
			}
		}()
	}
	wg.Wait()
}

func TestNoResourcesAndErrors(t *testing.T) {
	for _, tags := range []*model.ServiceTags{nil, {}, {Tags: map[int64]model.Tag{1: {Type: "UNBOUND"}}}} {
		enricher, err := New(greenplumDef(), tags)
		if err != nil {
			t.Fatal(err)
		}
		got, err := enricher.Enrich(model.AccessRequest{AccessType: "_any"})
		if err != nil || len(got) != 0 {
			t.Fatalf("tags=%+v error=%v", got, err)
		}
	}
	if _, err := New(greenplumDef(), &model.ServiceTags{IsDelta: true}); !errors.Is(err, ErrTagDelta) {
		t.Fatalf("delta error=%v", err)
	}
	badDef := greenplumDef()
	badDef.Resources[2].Matcher = "custom.Matcher"
	active := &model.ServiceTags{ServiceResources: []model.ServiceResource{taggedResource(1, "analytics")}}
	if _, err := New(badDef, active); err == nil {
		t.Error("unsupported matcher accepted")
	}
	badDef = greenplumDef()
	badDef.Resources[0].Parent = "table"
	if _, err := New(badDef, active); err == nil {
		t.Error("resource cycle accepted")
	}
	badTags := &model.ServiceTags{ServiceResources: []model.ServiceResource{taggedResource(1, "analytics")}, Tags: map[int64]model.Tag{1: {Type: "BAD", ValidityPeriods: []model.ValiditySchedule{{StartTime: "invalid"}}}}}
	if _, err := New(greenplumDef(), badTags); err == nil {
		t.Error("invalid tag validity accepted")
	}
	badTags = &model.ServiceTags{ServiceResources: []model.ServiceResource{taggedResource(1, "analytics")}}
	enricher, err := New(greenplumDef(), badTags)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enricher.Enrich(model.AccessRequest{ResourceMatchingScope: "UNKNOWN"}); err == nil {
		t.Error("unknown matching scope accepted")
	}
}

func greenplumDef() model.ServiceDef {
	return model.ServiceDef{Name: "greenplum", Resources: []model.ResourceDef{{Name: "database"}, {Name: "schema", Parent: "database"}, {Name: "table", Parent: "schema"}}}
}

func taggedResource(id int64, values ...string) model.ServiceResource {
	result := model.ServiceResource{ModelObject: model.ModelObject{ID: int64ptr(id)}, ResourceElements: make(map[string]model.PolicyResource)}
	for index, value := range values {
		result.ResourceElements[[]string{"database", "schema", "table"}[index]] = model.PolicyResource{Values: []string{value}}
	}
	return result
}

func requestResource(values ...string) model.AccessResource {
	result := model.AccessResource{Elements: make(map[string]string)}
	for index, value := range values {
		result.Elements[[]string{"database", "schema", "table"}[index]] = value
	}
	return result
}

func int64ptr(value int64) *int64 { return &value }

func assertTagMatches(t *testing.T, got []model.TagForEval, want []string) {
	t.Helper()
	var actual []string
	for _, tag := range got {
		actual = append(actual, tag.Type+":"+tag.MatchType)
	}
	want = slices.Clone(want)
	slices.Sort(actual)
	slices.Sort(want)
	if !reflect.DeepEqual(actual, want) {
		t.Fatalf("tags=%v, want=%v", actual, want)
	}
}
