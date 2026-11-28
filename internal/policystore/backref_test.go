package policystore

import (
	"encoding/json"
	"github.com/mmarti42/port/internal/model"
	"os"
	"testing"
)

func TestGreenplumBackreferencePrincipals(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/requestprocessor/backreference_access.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Tests []struct {
			Principal, Effective string
			PolicyID             int64
		}
	}
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	store, err := NewWithOptions("gpdb_dev", Options{NameTransformation: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = store.InstallDocuments(Documents{Policies: raw}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range fixture.Tests {
		req := model.AccessRequest{Resource: model.AccessResource{Elements: map[string]string{"database": "orders"}}, User: tc.Principal, AccessType: "select"}
		prepared, err := store.View().prepare(req)
		if err != nil || prepared.User != tc.Effective {
			t.Fatalf("%q mapped to %q (%v)", tc.Principal, prepared.User, err)
		}
		result, err := store.Evaluate(req)
		if err != nil || result.IsAllowed != (tc.PolicyID >= 0) || result.PolicyID != tc.PolicyID {
			t.Errorf("%q: expected %d, got %+v (%v)", tc.Principal, tc.PolicyID, result, err)
		}
	}
}
