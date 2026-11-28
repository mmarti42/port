package policystore

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/snapshot"
	"github.com/mmarti42/port/internal/tagenricher"
)

func TestGreenplumZoneRepositories(t *testing.T) {
	data, err := os.ReadFile("../../testdata/greenplum/zones/greenplum_zones.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := snapshot.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Tags  model.ServiceTags `json:"serviceTags"`
		Tests []struct {
			Name    string              `json:"name"`
			Request model.AccessRequest `json:"request"`
			Result  struct {
				IsAllowed bool  `json:"isAllowed"`
				IsAudited bool  `json:"isAudited"`
				PolicyID  int64 `json:"policyId"`
			} `json:"result"`
		} `json:"tests"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	store, err := New(doc.ServiceName)
	if err != nil {
		t.Fatal(err)
	}
	repos, needsTags, err := store.compileZoneRepositories(doc.ServiceDef.ServiceDef, doc, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !needsTags {
		t.Fatal("zone compiler lost the tag snapshot requirement")
	}
	enricher, err := tagenricher.New(doc.ServiceDef.ServiceDef, &fixture.Tags)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range fixture.Tests {
		t.Run(test.Name, func(t *testing.T) {
			tags, err := enricher.Enrich(test.Request)
			if err != nil {
				t.Fatal(err)
			}
			got, zone, err := repos.evaluate(test.Request, tags)
			if err != nil {
				t.Fatal(err)
			}
			if got.IsAllowed != test.Result.IsAllowed || got.IsAudited != test.Result.IsAudited || got.PolicyID != test.Result.PolicyID {
				t.Fatalf("zone=%q result=%+v expected=%+v", zone, got, test.Result)
			}
		})
	}
}

func TestZonedResourceTransforms(t *testing.T) {
	const document = `{
	  "serviceName":"gpdb_dev","serviceDef":{
	    "name":"greenplum","resources":[{"name":"database"},{"name":"schema","parent":"database"},{"name":"table","parent":"schema"}],"accessTypes":[{"name":"select"}],
	    "dataMaskDef":{"resources":[{"name":"database"},{"name":"schema","parent":"database"},{"name":"table","parent":"schema"}],"accessTypes":[{"name":"select"}]},
	    "rowFilterDef":{"resources":[{"name":"database"},{"name":"schema","parent":"database"},{"name":"table","parent":"schema"}],"accessTypes":[{"name":"select"}]}
	  },
	  "policies":[
	    {"id":100,"version":1,"name":"default mask","policyType":1,"policyPriority":1,"resources":{"database":{"values":["*"]},"schema":{"values":["*"]},"table":{"values":["*"]}},"dataMaskPolicyItems":[{"users":["alice"],"accesses":[{"type":"select","isAllowed":true}],"dataMaskInfo":{"dataMaskType":"CUSTOM","valueExpr":"default_mask"}}]},
	    {"id":101,"version":1,"name":"default row filter","policyType":2,"resources":{"database":{"values":["*"]},"schema":{"values":["*"]},"table":{"values":["*"]}},"rowFilterPolicyItems":[{"users":["alice"],"accesses":[{"type":"select","isAllowed":true}],"rowFilterInfo":{"filterExpr":"default_filter"}}]}
	  ],
	  "securityZones":{
	    "sales":{"resources":[{"database":["analytics"],"schema":["sales"]}],"policies":[
	      {"id":201,"version":2,"name":"low zone mask","zoneName":"sales","policyType":1,"resources":{"database":{"values":["analytics"]},"schema":{"values":["sales"]},"table":{"values":["*"]}},"dataMaskPolicyItems":[{"users":["alice"],"accesses":[{"type":"select","isAllowed":true}],"dataMaskInfo":{"dataMaskType":"CUSTOM","valueExpr":"lower_zone_mask"}}]},
	      {"id":202,"version":3,"name":"high zone mask","zoneName":"sales","policyType":1,"policyPriority":1,"resources":{"database":{"values":["analytics"]},"schema":{"values":["sales"]},"table":{"values":["*"]}},"dataMaskPolicyItems":[{"users":["alice"],"accesses":[{"type":"select","isAllowed":true}],"dataMaskInfo":{"dataMaskType":"CUSTOM","valueExpr":"zone_mask"}}]},
	      {"id":203,"version":4,"name":"zone row filter","zoneName":"sales","policyType":2,"resources":{"database":{"values":["analytics"]},"schema":{"values":["sales"]},"table":{"values":["*"]}},"rowFilterPolicyItems":[{"users":["alice"],"accesses":[{"type":"select","isAllowed":true}],"rowFilterInfo":{"filterExpr":"zone_filter"}}]}
	    ]},
	    "conflict_a":{"resources":[{"database":["analytics"],"schema":["conflict"]}],"policies":[]},
	    "conflict_b":{"resources":[{"database":["analytics"],"schema":["conflict"]}],"policies":[]}
	  }
	}`
	doc, err := snapshot.Parse([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(doc.ServiceName)
	if err != nil {
		t.Fatal(err)
	}
	repos, _, err := store.compileZoneRepositories(doc.ServiceDef.ServiceDef, doc, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		database, schema string
		kind             int
		policy           int64
		value            string
	}{
		{"archive", "public", model.DataMask, 100, "default_mask"},
		{"archive", "public", model.RowFilter, 101, "default_filter"},
		{"analytics", "sales", model.DataMask, 202, "zone_mask"},
		{"analytics", "sales", model.RowFilter, 203, "zone_filter"},
		{"analytics", "conflict", model.DataMask, 100, "default_mask"},
	} {
		request := model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": test.database, "schema": test.schema, "table": "orders"}}}
		got, _, err := repos.evaluateTransform(request, test.kind)
		if err != nil {
			t.Fatal(err)
		}
		value := got.MaskValue
		if test.kind == model.RowFilter {
			value = got.FilterExpr
		}
		if !got.IsAllowed || got.PolicyID != test.policy || value == nil || *value != test.value {
			t.Fatalf("%s.%s kind=%d result=%+v value=%v", test.database, test.schema, test.kind, got, value)
		}
	}
}
