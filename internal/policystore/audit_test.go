package policystore

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/audit"
	"github.com/mmarti42/port/internal/model"
)

func TestPlanningViewSuppressesOnlyItsEvents(t *testing.T) {
	var output bytes.Buffer
	store, _ := NewWithOptions("gpdb_dev", Options{Audit: audit.NewJSONSink(&output)})
	if err := store.Install(rolePolicy(1, "outer"), roleDoc(1, "outer")); err != nil {
		t.Fatal(err)
	}
	exec, finish := store.View().BeginAudit()
	probe, closeProbe := exec.WithoutAudit().BeginAudit()
	got, err := probe.Evaluate(functionRequest())
	closeProbe()
	if err != nil || !got.IsAudited || !got.IsAllowed || output.Len() != 0 {
		t.Fatalf("probe %+v, audit=%s, err=%v", got, output.Bytes(), err)
	}
	got, err = exec.Evaluate(functionRequest())
	finish()
	if err != nil || !got.IsAudited || bytes.Count(output.Bytes(), []byte{'\n'}) != 1 {
		t.Fatalf("execution %+v, audit=%s, err=%v", got, output.Bytes(), err)
	}
}

func TestAuditExclusionsAndExplicitFilterOrder(t *testing.T) {
	original := rolePolicy(1, "outer")
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(original, &wire); err != nil {
		t.Fatal(err)
	}
	wanted := true
	for _, tc := range []struct {
		key, value   string
		filter       *bool
		allowedAudit bool
	}{
		{audit.ExcludeGroups, "other, lab_group", nil, false}, {audit.ExcludeRoles, "outer", nil, false},
		{audit.ExcludeUsers, "unrelated", nil, true}, {audit.ExcludeUsers, "lab_member", &wanted, true},
	} {
		cfg := map[string]string{tc.key: tc.value}
		if tc.filter != nil {
			cfg["ranger.plugin.audit.filters"] = `[{"users":["lab_member"],"isAudited":true}]`
		}
		set, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		wire["serviceConfig"] = set
		doc, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		store, _ := NewWithOptions("gpdb_dev", Options{Audit: audit.NewJSONSink(&output)})
		if err = store.Install(doc, roleDoc(1, "outer")); err != nil {
			t.Fatal(err)
		}
		got, err := store.Evaluate(functionRequest())
		if err != nil || !got.IsAllowed || got.IsAudited != tc.allowedAudit || (output.Len() > 0) != tc.allowedAudit {
			t.Fatalf("%+v: %+v, %s, %v", tc, got, output.String(), err)
		}
	}
}

func TestAuditEventCarriesZoneTagsAndSource(t *testing.T) {
	data, err := os.ReadFile("../../testdata/greenplum/zones/greenplum_zones.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		ServiceName string
		ServiceTags json.RawMessage
	}
	if err = json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	store, _ := NewWithOptions(doc.ServiceName, Options{Audit: audit.NewJSONSink(&output)})
	if err = store.InstallDocuments(Documents{Policies: data, Tags: doc.ServiceTags}); err != nil {
		t.Fatal(err)
	}
	r := model.AccessRequest{User: "zone_reader", Action: "query", AccessType: "select", RequestData: "select id from orders", Resource: model.AccessResource{Elements: map[string]string{"database": "analytics", "schema": "classified", "table": "orders"}}}
	got, err := store.Evaluate(r)
	if err != nil || !got.IsAllowed {
		t.Fatalf("%+v, %v", got, err)
	}
	var event audit.Event
	if err = json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Policy != 802 || event.Zone == nil || *event.Zone != "classified" || event.Access == nil || *event.Access != "query" || event.Action == nil || *event.Action != "select" || len(event.Tags) == 0 || event.Resource == nil || *event.Resource != "analytics/classified/orders" {
		t.Fatalf("%+v", event)
	}
}

func TestMaskDeliversAuditBeforeFinalFilter(t *testing.T) {
	doc, err := os.ReadFile("../../testdata/greenplum/greenplum_transforms.json")
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err = json.Unmarshal(doc, &wire); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]string{"ranger.plugin.audit.filters": `[{"isAudited":false}]`}
	wire["serviceConfig"], err = json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	doc, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	var stream bytes.Buffer
	store, _ := NewWithOptions("gpdb_dev", Options{Audit: audit.NewJSONSink(&stream)})
	if err = store.InstallDocuments(Documents{Policies: doc, Tags: wire["serviceTags"]}); err != nil {
		t.Fatal(err)
	}
	r := model.AccessRequest{User: "fixture_reader", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "analytics", "schema": "public", "table": "invoices", "column": "account"}}}
	got, err := store.EvaluateTransform(r, model.DataMask)
	if err != nil || !got.IsAllowed || got.IsAudited {
		t.Fatalf("%+v, %v", got, err)
	}
	var event audit.Event
	if err = json.Unmarshal(stream.Bytes(), &event); err != nil || event.Policy != 301 {
		t.Fatalf("%+v, %v", event, err)
	}
}
