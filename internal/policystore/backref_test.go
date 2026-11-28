package policystore

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestGreenplumBackreferencePrincipals(t *testing.T) {
	checkMappedPrincipals(t, "backreference_access.json")
}

func TestGreenplumAssertionPrincipals(t *testing.T) {
	checkMappedPrincipals(t, "assertion_access.json")
}

func TestGreenplumCanonicalPrincipals(t *testing.T) {
	checkMappedPrincipals(t, "canonical_access.json")
}

func checkMappedPrincipals(t *testing.T, fixtureName string) {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/greenplum/requestprocessor/" + fixtureName)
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

func TestGreenplumLookbehindPrincipals(t *testing.T) {
	checkMappedPrincipals(t, "lookbehind_access.json")
}

func TestGreenplumRecoveredSurrogatePrincipals(t *testing.T) {
	checkMappedPrincipals(t, "surrogate_access.json")
}

func TestGreenplumCasedPrincipals(t *testing.T) {
	checkMappedPrincipals(t, "case_lower_access.json")
	checkMappedPrincipals(t, "case_upper_access.json")
}
