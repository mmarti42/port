package snapshot

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

const completeSnapshot = `{
  "serviceName":"gpdb_dev", "serviceId":9007199254740993,
  "policyVersion":0, "policyUpdateTime":1795856400123,
  "auditMode":"audit-all",
  "serviceConfig":{"policy.download.auth.users":"downloader","empty":"","nullable":null},
  "serviceDef":{
    "id":25,"version":3,"guid":"def-guid","name":"greenplum",
    "resources":[{"itemId":1,"name":"table","level":10,"mandatory":true,
      "matcherOptions":{"wildCard":true,"ignoreCase":"false"},"label":"Table"}],
    "accessTypes":[{"itemId":1,"name":"select","category":"READ"}],
    "dataMaskDef":{"maskTypes":[{"name":"CUSTOM","transformer":"{col}"}]},
    "futureDefinition":{"nested":[false,null,0]}
  },
  "policies":[{
    "id":11,"version":0,"guid":"policy-guid","name":"ordinary",
    "service":"gpdb_dev","serviceType":"greenplum","isEnabled":false,
    "isAuditEnabled":false,"policyType":0,"policyPriority":0,
    "resources":{"table":{"values":["orders"],"isExcludes":false}},
    "policyItems":[{"users":["alice"],"accesses":[{"type":"select","isAllowed":false}]}],
    "description":"retain metadata","policyLabels":["lab"],
    "options":{"arbitrary":{"value":9007199254740993}},
    "createTime":1795856400000
  },{
    "id":12,"name":"mask","policyType":1,
    "dataMaskPolicyItems":[{"users":["alice"],"dataMaskInfo":{"dataMaskType":"CUSTOM","valueExpr":"0"}}]
  },{
    "id":13,"name":"filter","policyType":2,
    "rowFilterPolicyItems":[{"users":["alice"],"rowFilterInfo":{"filterExpr":"tenant = 42"}}]
  }],
  "tagPolicies":{
    "serviceName":"gpdb_tags","serviceId":26,"policyVersion":2,
    "policyUpdateTime":"20261128-09:00:00.123-+0000",
    "serviceDef":{"name":"tag","resources":[{"name":"tag"}],"accessTypes":[{"name":"greenplum:select"}]},
    "serviceConfig":{"tag-setting":"retained"},
    "policies":[{"id":21,"name":"tag policy","resources":{"tag":{"values":["PII"]}},
      "denyPolicyItems":[{"users":["alice"],"accesses":[{"type":"select","isAllowed":true}]}]}]
  },
  "securityZones":{
    "finance":{
      "zoneName":"finance","containsAssociatedTagService":false,
      "resources":[{"database":["analytics"],"schema":["finance","payroll"]}],
      "policies":[{"id":31,"name":"zoned","zoneName":"finance","resources":{"table":{"values":["orders"]}}}],
      "policyDeltas":null,"futureZoneMetadata":{"keep":true}
    },
    "empty":{"zoneName":"empty","resources":[],"policies":[]}
  },
  "policyDeltas":null,"futureHeader":{"revision":9007199254740993}
}`

func TestCompleteSnapshot(t *testing.T) {
	snapshot, err := Parse([]byte(completeSnapshot))
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ServiceName != "gpdb_dev" || *snapshot.ServiceID != 9007199254740993 || *snapshot.PolicyVersion != 0 {
		t.Fatalf("unexpected snapshot identity: %+v", snapshot)
	}
	if snapshot.PolicyUpdateTime.UnixMilli() != 1795856400123 || *snapshot.AuditMode != "audit-all" {
		t.Fatalf("incorrect time or audit mode: %+v", snapshot)
	}
	if *snapshot.ServiceConfig["empty"] != "" || snapshot.ServiceConfig["nullable"] != nil {
		t.Fatalf("lost empty/null service configuration: %#v", snapshot.ServiceConfig)
	}
	def := snapshot.ServiceDef
	if def.Name != "greenplum" || *def.ID != 25 || *def.Version != 3 || *def.GUID != "def-guid" ||
		def.Resources[0].MatcherOptions["wildCard"] != "true" {
		t.Fatalf("incorrect typed service definition: %+v", def)
	}
	if len(snapshot.Policies) != 3 || snapshot.Policies[1].PolicyType != 1 || snapshot.Policies[2].PolicyType != 2 {
		t.Fatal("dropped or changed non-ACCESS policies")
	}
	policy := snapshot.Policies[0]
	if policy.ID != 11 || *policy.Version != 0 || *policy.Service != "gpdb_dev" || *policy.ServiceType != "greenplum" || *policy.GUID != "policy-guid" ||
		*policy.IsEnabled || *policy.IsAuditEnabled || *policy.PolicyItems[0].Accesses[0].IsAllowed {
		t.Fatalf("lost explicit false/zero policy fields: %+v", policy)
	}
	assertJSONEqual(t, policy.Field("options"), `{"arbitrary":{"value":9007199254740993}}`)
	assertJSONEqual(t, def.Field("futureDefinition"), `{"nested":[false,null,0]}`)
	assertJSONEqual(t, snapshot.Policies[1].Field("dataMaskPolicyItems"), `[{"users":["alice"],"dataMaskInfo":{"dataMaskType":"CUSTOM","valueExpr":"0"}}]`)
	assertJSONEqual(t, snapshot.Policies[2].Field("rowFilterPolicyItems"), `[{"users":["alice"],"rowFilterInfo":{"filterExpr":"tenant = 42"}}]`)
	assertJSONEqual(t, snapshot.Field("futureHeader"), `{"revision":9007199254740993}`)
	assertJSONEqual(t, snapshot.OriginalJSON(), completeSnapshot)

	tags := snapshot.TagPolicies
	if tags.ServiceName != "gpdb_tags" || tags.ServiceDef.Name != "tag" || *tags.PolicyVersion != 2 ||
		len(tags.Policies) != 1 || tags.Policies[0].ID != 21 || *tags.AuditMode != AuditDefault || tags.Presence("auditMode") != Missing ||
		tags.PolicyUpdateTime.UnixMilli() != 1795856400123 || *tags.ServiceConfig["tag-setting"] != "retained" {
		t.Fatalf("incorrect tag bundle: %+v", tags)
	}
	finance := snapshot.SecurityZones["finance"]
	if finance.ZoneName != "finance" || *finance.ContainsAssociatedTagService || finance.Policies[0].ID != 31 ||
		finance.Policies[0].ZoneName != "finance" || finance.Resources[0]["database"][0] != "analytics" ||
		len(finance.Resources[0]["schema"]) != 2 || finance.Presence("policyDeltas") != Null {
		t.Fatalf("incorrect zone: %+v", finance)
	}
	assertJSONEqual(t, finance.Field("futureZoneMetadata"), `{"keep":true}`)
	if snapshot.SecurityZones["empty"].Presence("containsAssociatedTagService") != Missing {
		t.Fatal("invented zone tag association")
	}
}

func TestEmptySnapshotPresence(t *testing.T) {
	for _, test := range []struct {
		name  string
		tail  string
		state Presence
		audit *string
	}{
		{"omitted", ``, Missing, stringPointer(AuditDefault)},
		{"null", `,"policies":null,"tagPolicies":null,"securityZones":null,"serviceConfig":null,"auditMode":null`, Null, nil},
		{"explicit empty", `,"policies":[],"securityZones":{},"serviceConfig":{},"auditMode":""`, Present, stringPointer("")},
	} {
		t.Run(test.name, func(t *testing.T) {
			snapshot, err := Parse([]byte(`{"serviceName":"empty","serviceDef":{"name":"greenplum"}` + test.tail + `}`))
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"policies", "securityZones", "serviceConfig", "auditMode"} {
				if snapshot.Presence(name) != test.state {
					t.Errorf("%s presence = %v, want %v", name, snapshot.Presence(name), test.state)
				}
			}
			if len(snapshot.Policies) != 0 || len(snapshot.SecurityZones) != 0 || snapshot.TagPolicies != nil {
				t.Fatal("empty snapshot gained policies, tags, or zones")
			}
			if (snapshot.AuditMode == nil) != (test.audit == nil) ||
				(snapshot.AuditMode != nil && *snapshot.AuditMode != *test.audit) {
				t.Fatalf("incorrect audit default: %v", snapshot.AuditMode)
			}
		})
	}
}

func TestRejectInvalidSnapshots(t *testing.T) {
	for _, input := range []string{
		``, `null`, `[]`, `{}`, `{"serviceName":"dev"}`,
		`{"serviceName":" ","serviceDef":{"name":"greenplum"}}`,
		`{"serviceName":"dev","serviceDef":null}`,
		`{"serviceName":"dev","serviceDef":{}}`,
		`{"serviceName":"dev","serviceDef":[]}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"policies":{}}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"policies":[null]}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"policies":[{"isEnabled":"true"}]}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"serviceId":1.5}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"serviceId":9223372036854775808}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"auditMode":false}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"serviceConfig":{"bad":42}}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"policyUpdateTime":"yesterday"}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"tagPolicies":{}}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"tagPolicies":[]}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"tagPolicies":{"serviceName":"tags","serviceDef":{"name":"tag"},"policies":[null]}}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"securityZones":{"bad":null}}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"securityZones":{"bad":{"resources":[{"table":"orders"}]}}}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"}} {}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"}} trailing`,
	} {
		t.Run(input, func(t *testing.T) {
			snapshot, err := Parse([]byte(input))
			if err == nil || snapshot != nil {
				t.Fatalf("invalid snapshot accepted: %+v, error: %v", snapshot, err)
			}
		})
	}
}

func TestRejectDeltas(t *testing.T) {
	for _, input := range []string{
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"policyDeltas":[]}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"policies":[],"policyDeltas":[{"changeType":1,"policy":{"id":1}}]}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"securityZones":{"finance":{"zoneName":"finance","policyDeltas":[]}}}`,
		`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"tagPolicies":{"serviceName":"tags","serviceDef":{"name":"tag"},"policyDeltas":[]}}`,
	} {
		_, err := Parse([]byte(input))
		if !errors.Is(err, ErrPolicyDeltas) {
			t.Fatalf("expected delta error, got %v for %s", err, input)
		}
	}
}

func TestSourceCopiesAndPolicyPresence(t *testing.T) {
	input := []byte(`{"serviceName":"dev","serviceDef":{"name":"greenplum"},"policies":[{"isEnabled":null},{"isEnabled":false},{}]}`)
	snapshot, err := Parse(input)
	if err != nil {
		t.Fatal(err)
	}
	for index, want := range []Presence{Null, Present, Missing} {
		if snapshot.Policies[index].Presence("isEnabled") != want {
			t.Errorf("policy %d lost isEnabled presence", index)
		}
	}
	field := snapshot.Field("serviceName")
	field[1] = 'X'
	input[0] = 'X'
	original := snapshot.OriginalJSON()
	original[0] = 'X'
	if string(snapshot.Field("serviceName")) != `"dev"` || snapshot.OriginalJSON()[0] != '{' || snapshot.Field("absent") != nil {
		t.Fatal("source exposed mutable backing data")
	}
	assertJSONEqual(t, snapshot.Policies[0].Field("isEnabled"), `null`)
}

func TestLoadReaderFailure(t *testing.T) {
	readerErr := errors.New("reader failed")
	_, err := Load(io.MultiReader(strings.NewReader(`{"serviceName":"dev"`), failingReader{readerErr}))
	if !errors.Is(err, readerErr) {
		t.Fatalf("lost reader failure: %v", err)
	}
}

func TestRangerDates(t *testing.T) {
	for _, timestamp := range []string{`1795856400123`, `"20261128-12:00:00.123-+0300"`, `"2026-11-28T09:00:00.123Z"`, `"2026-11-28T12:00:00.123+0300"`} {
		var date Date
		if err := json.Unmarshal([]byte(timestamp), &date); err != nil {
			t.Fatalf("%s: %v", timestamp, err)
		}
		if !date.Equal(time.UnixMilli(1795856400123)) {
			t.Errorf("%s parsed as %s", timestamp, date.Time)
		}
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func stringPointer(value string) *string { return &value }

func assertJSONEqual(t *testing.T, actual []byte, expected string) {
	t.Helper()
	var actualCompact, expectedCompact bytes.Buffer
	if err := json.Compact(&actualCompact, actual); err != nil {
		t.Fatalf("invalid JSON %q: %v", actual, err)
	}
	if err := json.Compact(&expectedCompact, []byte(expected)); err != nil {
		t.Fatal(err)
	}
	if actualCompact.String() != expectedCompact.String() {
		t.Fatalf("JSON changed\ngot  %s\nwant %s", actualCompact.String(), expectedCompact.String())
	}
}
