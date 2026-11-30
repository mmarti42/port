package policystore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/resourceacl"
)

func TestDisabledJavaScriptServiceSelectors(t *testing.T) {
	data, err := os.ReadFile("../../testdata/greenplum/embedded/dynamic_tags.json")
	if err != nil {
		t.Fatal(err)
	}
	var base map[string]json.RawMessage
	if err := json.Unmarshal(data, &base); err != nil {
		t.Fatal(err)
	}
	delete(base, "serviceTags")
	base["serviceDef"] = json.RawMessage(`{"name":"greenplum","resources":[{"name":"database"},{"name":"table","parent":"database","isValidLeaf":true}],"accessTypes":[{"name":"select"}]}`)
	base["policies"] = json.RawMessage(`[{"id":45,"resources":{"database":{"values":["*"]},"table":{"values":["*"]}},"policyItems":[{"groups":["public"],"accesses":[{"type":"select"}]}]}]`)
	initial, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"tags", "audit"} {
		t.Run(source, func(t *testing.T) {
			options := Options{CacheFile: filepath.Join(t.TempDir(), "cache.json")}
			store, err := NewWithOptions("gpdb_dynamic_tags", options)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Install(initial, nil); err != nil {
				t.Fatal(err)
			}
			req := model.AccessRequest{User: "reader", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "finance", "table": "orders"}}}
			held := store.View()
			if got, err := held.Evaluate(req); err != nil || !got.IsAllowed {
				t.Fatalf("initial static grant: %+v, %v", got, err)
			}
			var update Documents
			const selector = `{"database":{"values":["finance"]},"table":{"values":["${{not valid JS!}}"]}}`
			if source == "tags" {
				update.Tags = []byte(`{"serviceName":"gpdb_dynamic_tags","tagVersion":3,"tags":{"1":{"type":"PERSONAL"}},"serviceResources":[{"id":7,"resourceElements":` + selector + `}],"resourceToTagIds":{"7":[1]}}`)
			} else {
				var doc map[string]json.RawMessage
				if err := json.Unmarshal(initial, &doc); err != nil {
					t.Fatal(err)
				}
				doc["policyVersion"] = json.RawMessage("3")
				doc["serviceConfig"], err = json.Marshal(map[string]string{"ranger.plugin.audit.filters": `[{"resources":` + selector + `,"isAudited":false}]`})
				if err != nil {
					t.Fatal(err)
				}
				update.Policies, err = json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := store.InstallDocuments(update); err != nil {
				t.Fatalf("install %s update: %v", source, err)
			}
			cold, err := NewWithOptions("gpdb_dynamic_tags", options)
			if err != nil {
				t.Fatal(err)
			}
			if err := cold.RestoreCache(); err != nil {
				t.Fatal(err)
			}
			for _, view := range []View{store.View(), cold.View()} {
				got, err := view.Evaluate(req)
				const reason = "JavaScript execution is disabled"
				if err != nil || got.IsAllowed || !got.IsAccessDetermined || got.Reason != reason || got.PolicyID != -1 || got.PolicyVersion != nil {
					t.Fatalf("%s access: %+v, %v", source, got, err)
				}
				for _, kind := range []int{model.DataMask, model.RowFilter} {
					typed, err := view.EvaluateTransform(req, kind)
					if err != nil || typed.IsAllowed || !typed.IsAccessDetermined || typed.Reason != reason || typed.PolicyID != -1 || typed.MaskValue != nil || typed.FilterExpr != nil {
						t.Fatalf("%s typed: %+v, %v", source, typed, err)
					}
				}
				acls, err := view.GetResourceACLs(req)
				right := acls.Groups["public"]["select"]
				if err != nil || right.Result != resourceacl.Denied || !right.IsFinal || right.Reason != reason || right.PolicyID != -1 {
					t.Fatalf("%s ACL: %+v, %v", source, acls, err)
				}
				outside := req
				outside.Resource.Elements = map[string]string{"database": "marketing", "table": "orders"}
				if got, err := view.Evaluate(outside); err != nil || !got.IsAllowed || got.PolicyID != 45 {
					t.Fatalf("%s outside selector: %+v, %v", source, got, err)
				}
			}
			if got, err := held.Evaluate(req); err != nil || !got.IsAllowed {
				t.Fatalf("previous view mutated: %+v, %v", got, err)
			}
		})
	}
}
