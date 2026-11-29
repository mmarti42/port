package requestprocessor

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

type fixtures struct {
	RegexCases []struct {
		Name, Input, Expected string
		Separator             *string
		Patterns              []string
	}
	ProcessorCases []struct {
		Name                string
		TrustedPreprocessed bool
		Options             Options
		ServiceConfig       map[string]*string
		UserStore           *model.RangerUserStore
		Request             model.AccessRequest
		Expected            map[string]any
	}
}

func loadFixtures(t *testing.T) fixtures {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/apache/requestprocessor/preprocess.json")
	if err != nil {
		t.Fatal(err)
	}
	var ret fixtures
	if err := json.Unmarshal(raw, &ret); err != nil {
		t.Fatal(err)
	}
	return ret
}
func str(value string) *string { return &value }

func TestJavaRegExFixtures(t *testing.T) {
	for _, tc := range loadFixtures(t).RegexCases {
		t.Run(tc.Name, func(t *testing.T) {
			config := map[string]*string{UsernameHandler: str(RegexHandlerClass), RegexSeparator: tc.Separator}
			for index, value := range tc.Patterns {
				key := UsernameRegex
				if index != 0 {
					key += "." + strconv.Itoa(index)
				}
				config[key] = str(value)
			}
			mapper, err := newMapper(UsernameHandler, UsernameRegex, config)
			if err != nil {
				t.Fatal(err)
			}
			got, err := mapper.transform(tc.Input)
			if err != nil || got != tc.Expected {
				t.Logf("rules: %#v", mapper.rules)
				t.Fatalf("got %q, %v; want %q", got, err, tc.Expected)
			}
		})
	}
}

func TestJavaPreprocessFixtures(t *testing.T) {
	for _, tc := range loadFixtures(t).ProcessorCases {
		t.Run(tc.Name, func(t *testing.T) {
			p, err := New(tc.Options, tc.ServiceConfig, Environment{UserStore: tc.UserStore})
			if err != nil {
				t.Fatal(err)
			}
			before, _ := json.Marshal(tc.Request)
			tc.Request.Preprocessed = tc.TrustedPreprocessed
			got, err := p.PreProcess(tc.Request)
			if tc.Expected["error"] == true {
				if err == nil {
					t.Fatal("expected Java failure")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var client, cluster, kind any
			if got.HasClientIP() {
				client = got.ClientIPAddress
			}
			if got.ClusterNameSpecified || got.ClusterName != "" {
				cluster = got.ClusterName
			}
			if got.ClusterTypeSpecified || got.ClusterType != "" {
				kind = got.ClusterType
			}
			// RequestProcessorOracle sorts this field before serializing its
			// observations. Actual Set order is compared by the public HTTP tests.
			groups := slices.Clone(got.UserGroups)
			slices.SortFunc(groups, model.CompareJavaStrings)
			actual := map[string]any{"user": got.User, "userGroups": groups, "clientIPAddress": client, "clusterName": cluster, "clusterType": kind,
				"tokenUser": got.Context["token:USER"], "tokenOwner": got.Context["token:OWNER"], "preprocessed": got.Context[Preprocessed]}
			// Compare JSON values to normalize []string versus []any.
			raw, _ := json.Marshal(actual)
			var normalized map[string]any
			_ = json.Unmarshal(raw, &normalized)
			for key, want := range tc.Expected {
				if !reflect.DeepEqual(normalized[key], want) {
					t.Errorf("%s: got %#v, want %#v", key, normalized[key], want)
				}
			}
			after, _ := json.Marshal(tc.Request)
			if string(before) != string(after) {
				t.Fatal("mutated caller request")
			}
		})
	}
}

func TestInvalidBoundaryRuleKeepsUsername(t *testing.T) {
	const invalid = `\B{g}`
	if _, err := CompileJavaPattern(invalid, false); err == nil || errors.Is(err, ErrUnsupportedRegex) {
		t.Fatalf("expected a Java syntax error for %q, got %v", invalid, err)
	}
	p, err := New(Options{NameTransformation: true}, map[string]*string{
		UsernameHandler: str(RegexHandlerClass), UsernameRegex: str("s#" + invalid + "#X#"), RegexSeparator: str("#"),
	}, Environment{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.PreProcess(model.AccessRequest{User: "alice"})
	if err != nil || got.User != "alice" {
		t.Fatalf("Ranger keeps alice for this invalid mapping, got %q, %v", got.User, err)
	}
}

type testRoles struct{}

func (testRoles) RolesForUserAndGroups(user string, groups []string) []string {
	return []string{user + ":" + groups[0]}
}

type testZones struct{}

func (testZones) ZonesForResourceAndChildren(model.AccessResource) ([]string, error) {
	return []string{"lab"}, nil
}

type testEnricher struct{ t *testing.T }

func (e testEnricher) Enrich(r model.AccessRequest) ([]model.TagForEval, error) {
	if r.User != "alice" || r.Context["token:USER"] != "alice" || !reflect.DeepEqual(r.UserRoles, []string{"alice:ranger"}) || !reflect.DeepEqual(r.ResourceZones, []string{"lab"}) {
		e.t.Fatalf("wrong preprocessing order: %+v", r)
	}
	return []model.TagForEval{{Type: "PII"}}, nil
}
func TestRolesZonesAndTagsSeeFinalIdentity(t *testing.T) {
	p, err := New(Options{ConvertEmailToUsername: true, UseRangerGroups: true}, nil, Environment{UserStore: &model.RangerUserStore{UserGroupMapping: map[string][]string{"alice": {"ranger"}}}, Roles: testRoles{}, Zones: testZones{}, Enricher: testEnricher{t}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.PreProcess(model.AccessRequest{User: "alice@example.org"})
	if err != nil || len(got.Tags) != 1 || got.Context[Preprocessed] != true {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestExternalProcessedFlagCannotSkipEnrichment(t *testing.T) {
	p, err := New(Options{ConvertEmailToUsername: true, UseRangerGroups: true}, nil, Environment{UserStore: &model.RangerUserStore{UserGroupMapping: map[string][]string{"alice": {"ranger"}}}, Roles: testRoles{}, Zones: testZones{}, Enricher: testEnricher{t}})
	if err != nil {
		t.Fatal(err)
	}
	var request model.AccessRequest
	if err := json.Unmarshal([]byte(`{"user":"alice@example.org","Preprocessed":true,"context":{"ISREQUESTPREPROCESSED":true}}`), &request); err != nil {
		t.Fatal(err)
	}
	if request.Preprocessed {
		t.Fatal("decoded trusted in-memory flag from JSON")
	}
	got, err := p.PreProcess(request)
	if err != nil || got.User != "alice" || len(got.Tags) != 1 || !reflect.DeepEqual(got.ResourceZones, []string{"lab"}) {
		t.Fatalf("skipped required preprocessing: %+v %v", got, err)
	}
	// A second pass on this processor must not apply mappings or enrichment twice.
	again, err := p.PreProcess(got)
	if err != nil || !reflect.DeepEqual(again, got) {
		t.Fatalf("not idempotent: %+v %v", again, err)
	}
}

func TestRequestJSONPresence(t *testing.T) {
	for _, raw := range []string{`{}`, `{"clientIPAddress":null,"remoteIPAddress":null,"clusterName":null,"clusterType":null}`, `{"clientIPAddress":"","remoteIPAddress":"","clusterName":"","clusterType":""}`} {
		var req model.AccessRequest
		if err := req.DecodeStrict([]byte(raw)); err != nil {
			t.Fatal(err)
		}
		present := raw[len(raw)-2] == '"'
		if req.HasClientIP() != present || req.RemoteIPSpecified != present || req.ClusterNameSpecified != present || req.ClusterTypeSpecified != present {
			t.Fatalf("presence lost for %s: %+v", raw, req)
		}
	}
}
