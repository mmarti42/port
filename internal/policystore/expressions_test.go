package policystore

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestGreenplumStoreEvaluatesApacheTransformExpressions(t *testing.T) {
	data, err := os.ReadFile("../../testdata/apache/test_policyengine_hive_mask_filter_with_req_expressions.json")
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the unchanged Apache policies and test requests under the service
	// type accepted by the production Greenplum Store.
	var doc struct {
		ServiceName string
		ServiceDef  model.ServiceDef
		Tests       []struct {
			Name                            string
			Request                         model.AccessRequest
			UserAttributes                  map[string]map[string]string
			DataMaskResult, RowFilterResult *struct {
				PolicyID       int64
				AdditionalInfo struct{ MaskedValue, FilterExpr string }
			}
		}
	}
	if err = json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err = json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	doc.ServiceDef.Name = "greenplum"
	wire["serviceDef"], err = json.Marshal(doc.ServiceDef)
	if err != nil {
		t.Fatal(err)
	}
	data, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	store, _ := NewWithOptions(doc.ServiceName, Options{EnableImplicitUserStoreEnricher: true})
	if len(doc.Tests) != 4 {
		t.Fatal("expected four Apache cases")
	}
	for _, tc := range doc.Tests {
		t.Run(tc.Name, func(t *testing.T) {
			users, err := json.Marshal(model.RangerUserStore{UserAttrMapping: tc.UserAttributes, GroupAttrMapping: map[string]map[string]string{}})
			if err != nil {
				t.Fatal(err)
			}
			if err = store.InstallDocuments(Documents{Policies: data, UserStore: users}); err != nil {
				t.Fatal(err)
			}
			kind, want := model.DataMask, tc.DataMaskResult
			if want == nil {
				kind, want = model.RowFilter, tc.RowFilterResult
			}
			got, err := store.EvaluateTransform(tc.Request, kind)
			if err != nil || !got.IsAllowed || got.PolicyID != want.PolicyID {
				t.Fatalf("%+v, %v", got, err)
			}
			if kind == model.DataMask && (got.MaskValue == nil || *got.MaskValue != want.AdditionalInfo.MaskedValue) {
				t.Fatalf("unexpected mask %+v", got)
			}
			if kind == model.RowFilter && (got.FilterExpr == nil || *got.FilterExpr != want.AdditionalInfo.FilterExpr) {
				t.Fatalf("unexpected filter %+v", got)
			}
		})
	}
}

func TestInstallChecksResourceExpressionsAndGroupBindings(t *testing.T) {
	policy := string(scriptPolicy("HAS_USER_ATTR('db') && HAS_UG_ATTR('region') && UGA.sVal.region === 'west' && UG.lab_group.region === 'west' && UGNAMES.includes('lab_group')"))
	policy = strings.Replace(policy, `"values":["sample"]`, `"values":["${{USER.db}}"]`, 1)
	store, _ := NewWithOptions("gpdb_dev", Options{EnableImplicitUserStoreEnricher: true})
	users := []byte(`{"userAttrMapping":{"lab_member":{"db":"sample"}},"groupAttrMapping":{"lab_group":{"region":"west"}}}`)
	if err := store.InstallDocuments(Documents{Policies: []byte(policy), UserStore: users}); err != nil {
		t.Fatal(err)
	}
	expectDecision(t, store, functionRequest(), true)
	for _, bad := range []string{"true || JavaImporter()", "ctx.unsupported()", "USER.constructor", "globalThis.USER.db"} {
		replacement := strings.Replace(policy, "USER.db", bad, 1)
		if err := store.Install([]byte(replacement), nil); err == nil {
			t.Fatalf("accepted %s", bad)
		}
		expectDecision(t, store, functionRequest(), true)
	}
}
