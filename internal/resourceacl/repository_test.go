package resourceacl

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func permissionFixture(t *testing.T, filename string) (*Repository, model.ServiceDef) {
	t.Helper()
	data, err := os.ReadFile("../../testdata/greenplum/" + filename)
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		ServiceDef model.ServiceDef
		Policies   []model.Policy
	}
	if err = json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	r, err := New(fixture.ServiceDef, fixture.Policies, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r, fixture.ServiceDef
}

func TestFinalDecisionAndLastReportedPolicy(t *testing.T) {
	r, _ := permissionFixture(t, "acl/greenplum_permissions.json")
	input := model.AccessRequest{Resource: model.AccessResource{Elements: map[string]string{"database": "lab", "schema": "acl", "table": "priority"}}}
	read := func() AccessResult {
		acl, err := r.GetResourceACLs(input, false, false)
		if err != nil {
			t.Fatal(err)
		}
		return acl.Users["reader"]["select"]
	}
	got := read()
	if got.Result != Denied || !got.IsFinal || got.PolicyID != 503 || got.PolicyVersion == nil || *got.PolicyVersion != 5 {
		t.Fatalf("got %+v", got)
	}
	*got.PolicyVersion = -99
	if *read().PolicyVersion != 5 {
		t.Fatal("caller mutated immutable policy version")
	}
}

func TestRawTransformsAreIndependentCopies(t *testing.T) {
	r, _ := permissionFixture(t, "greenplum_transforms.json")
	input := model.AccessRequest{Resource: model.AccessResource{Elements: map[string]string{"database": "analytics", "schema": "public", "table": "invoices", "column": "account"}}}
	read := func() Transform {
		acl, err := r.GetResourceACLs(input, true, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(acl.DataMasks) != 2 {
			t.Fatalf("got %d masks", len(acl.DataMasks))
		}
		return acl.DataMasks[0]
	}
	mask := read()
	*mask.MaskInfo.DataMaskType = "modified"
	mask.Users[0] = "modified"
	next := read()
	if *next.MaskInfo.DataMaskType != "MASK_CUSTOM" || next.Users[0] != "fixture_reader" {
		t.Fatalf("caller changed installed mask: %+v", next)
	}
}
