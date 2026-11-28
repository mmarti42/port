package authz

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/mmarti42/port/internal/audit"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

func TestEmbeddedAuthorizerApacheAuditAssertions(t *testing.T) {
	policies, err := os.ReadFile("../../testdata/apache/test_hive/dev_hive.json")
	if err != nil {
		t.Fatal(err)
	}
	var src struct {
		ServiceDef  model.ServiceDef
		ServiceName string
		Policies    []model.Policy
	}
	if err = json.Unmarshal(policies, &src); err != nil {
		t.Fatal(err)
	}
	// The upstream audit case exercises the default database/table/column
	// hierarchy and the resource policies. Only this portion is used for GP.
	src.ServiceDef.Name = "greenplum"
	src.ServiceDef.Resources = slices.DeleteFunc(src.ServiceDef.Resources, func(d model.ResourceDef) bool { return d.Name != "database" && d.Name != "table" && d.Name != "column" })
	policies, err = json.Marshal(map[string]any{"serviceName": src.ServiceName, "policies": src.Policies, "serviceDef": src.ServiceDef})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../testdata/apache/test_hive/tests_authz.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Request Request
		Audits  []map[string]any
	}
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	var stream bytes.Buffer
	store, err := policystore.NewWithOptions(src.ServiceName, policystore.Options{Audit: audit.NewJSONSink(&stream), AuditAppType: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Install(policies, nil); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, tc := range cases {
		if tc.Audits == nil {
			continue
		}
		ran++
		stream.Reset()
		if _, err = Authorize(store.View(), src.ServiceName, tc.Request); err != nil {
			t.Fatal(err)
		}
		lines := bytes.Split(bytes.TrimSpace(stream.Bytes()), []byte("\n"))
		if len(lines) != len(tc.Audits) {
			t.Fatalf("got %d events, expected %d", len(lines), len(tc.Audits))
		}
		for i, raw := range lines {
			var event map[string]any
			if err = json.Unmarshal(raw, &event); err != nil {
				t.Fatal(err)
			}
			for k, want := range tc.Audits[i] {
				if !reflect.DeepEqual(event[k], want) {
					t.Errorf("%s: %v, want %v", k, event[k], want)
				}
			}
		}
	}
	if ran != 1 {
		t.Fatalf("expected the release's one explicit audit case, got %d", ran)
	}
}
