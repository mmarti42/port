package transformpolicy

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestApacheHiveMasking(t *testing.T) {
	data, err := os.ReadFile("../../testdata/apache/test_policyengine_hive_mask_filter.json")
	if err != nil {
		t.Fatal(err)
	}
	type expectation struct {
		PolicyID       int64
		AdditionalInfo struct{ MaskType, MaskCondition, MaskValue, FilterExpr *string }
	}
	var suite struct {
		ServiceDef model.ServiceDef
		Policies   []model.Policy
		Tests      []struct {
			Name                            string
			Request                         model.AccessRequest
			DataMaskResult, RowFilterResult *expectation
		}
	}
	if err = json.Unmarshal(data, &suite); err != nil {
		t.Fatal(err)
	}
	e, err := New(suite.ServiceDef, suite.Policies, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(suite.Tests) != 16 {
		t.Fatalf("expected 16 Apache test cases, got %d", len(suite.Tests))
	}
	for _, tc := range suite.Tests {
		t.Run(tc.Name, func(t *testing.T) {
			kind, want := model.DataMask, tc.DataMaskResult
			if want == nil {
				kind, want = model.RowFilter, tc.RowFilterResult
			}
			got, err := e.Evaluate(tc.Request, kind)
			if err != nil {
				t.Fatal(err)
			}
			if got.PolicyID != want.PolicyID || !reflect.DeepEqual([]*string{got.MaskType, got.MaskCondition, got.MaskValue, got.FilterExpr}, []*string{want.AdditionalInfo.MaskType, want.AdditionalInfo.MaskCondition, want.AdditionalInfo.MaskValue, want.AdditionalInfo.FilterExpr}) {
				t.Fatalf("got %+v, expected %+v", got, want)
			}
		})
	}
}

func TestFirstMatchedItemReturnsIndependentMaskValues(t *testing.T) {
	def := model.ServiceDef{Resources: []model.ResourceDef{{Name: "column"}}, AccessTypes: []model.AccessTypeDef{{Name: "select"}}, DataMaskDef: &model.TransformDef{Resources: []model.ResourceDef{{Name: "column"}}}}
	v, condition, value := int64(12), "sensitive", "case when sensitive then null else {col} end"
	first, second := "CUSTOM", "NULL"
	item := model.TransformItem{PolicyItem: model.PolicyItem{Accesses: []model.PolicyItemAccess{{Type: "select"}}, Roles: []string{"staff"}}, DataMaskInfo: &model.DataMaskInfo{DataMaskType: &first, ConditionExpr: &condition, ValueExpr: &value}}
	fallback := item
	fallback.DataMaskInfo = &model.DataMaskInfo{DataMaskType: &second}
	p := model.Policy{ID: 3, Version: &v, PolicyType: model.DataMask, Resources: map[string]model.PolicyResource{"column": {Values: []string{"name"}}}, DataMaskPolicyItems: []model.TransformItem{item, fallback}}
	e, err := New(def, []model.Policy{p}, map[string][]string{"alice": {"staff"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"column": "name"}}}
	for range 2 {
		result, err := e.Evaluate(r, model.DataMask)
		if err != nil || result.MaskType == nil || *result.MaskType != first || result.MaskCondition == nil || *result.MaskCondition != condition || result.MaskValue == nil || *result.MaskValue != value || result.PolicyVersion == nil || *result.PolicyVersion != 12 {
			t.Fatalf("%+v, %v", result, err)
		}
		*result.MaskType = "changed"
		*result.PolicyVersion = 0
	}
}

func TestTaggedMaskAndRowFilter(t *testing.T) {
	def := model.ServiceDef{Name: "greenplum", Resources: []model.ResourceDef{{Name: "table"}}, AccessTypes: []model.AccessTypeDef{{Name: "select"}}}
	td := model.ServiceDef{Name: "tag", Resources: []model.ResourceDef{{Name: "tag"}}, AccessTypes: []model.AccessTypeDef{{Name: "greenplum:select"}}, DataMaskDef: &model.TransformDef{Resources: []model.ResourceDef{{Name: "tag"}}}, RowFilterDef: &model.TransformDef{Resources: []model.ResourceDef{{Name: "tag"}}}}
	mask, foreign, expr := "greenplum:CUSTOM", "hive:MASK", "department = current_user"
	pi := model.PolicyItem{Groups: []string{"public"}, Accesses: []model.PolicyItemAccess{{Type: "greenplum:select"}}}
	p := model.Policy{ID: 4, PolicyType: model.DataMask, Resources: map[string]model.PolicyResource{"tag": {Values: []string{"sensitive"}}}, DataMaskPolicyItems: []model.TransformItem{
		{PolicyItem: pi, DataMaskInfo: &model.DataMaskInfo{DataMaskType: &foreign}}, {PolicyItem: pi, DataMaskInfo: &model.DataMaskInfo{DataMaskType: &mask}},
	}}
	row := model.Policy{ID: 5, PolicyType: model.RowFilter, Resources: p.Resources, RowFilterPolicyItems: []model.TransformItem{{PolicyItem: pi, RowFilterInfo: &model.RowFilterInfo{FilterExpr: &expr}}}}
	e, err := NewWithTags(def, nil, nil, nil, td, []model.Policy{p, row})
	if err != nil {
		t.Fatal(err)
	}
	r := model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"table": "orders"}}}
	tags := []model.TagForEval{{Type: "sensitive", MatchType: "ANCESTOR"}}
	d, err := e.EvaluateWithTags(r, model.DataMask, tags)
	if err != nil || d.PolicyID != 4 || d.MaskType == nil || *d.MaskType != "CUSTOM" || !d.IsAudited {
		t.Fatalf("mask: %+v, %v", d, err)
	}
	d, err = e.EvaluateWithTags(r, model.RowFilter, tags)
	if err != nil || d.PolicyID != 5 || d.FilterExpr == nil || *d.FilterExpr != expr || !d.IsAllowed {
		t.Fatalf("filter: %+v, %v", d, err)
	}
}
