package pdprest

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/snapshot"
)

func TestCrossFieldStringIdentity(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/cross-field-identity", "http.json", 122, false)
}

func TestScriptsReadingReservedContextFieldsAreDenied(t *testing.T) {
	data, err := os.ReadFile("../../testdata/greenplum/requestscripts/cross-field-identity/policies.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc snapshot.ServicePolicies
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc.Policies = doc.Policies[:1]
	for _, key := range []string{"token:USER", "LOCATION_FORMAT_DOT_COUNTRY_CODE", "USERSTORE", "TAGS"} {
		t.Run(key, func(t *testing.T) {
			doc.Policies[0].PolicyItems[0].Conditions[0].Values = []string{
				"ctx.getRequestContextAttribute('" + key + "') === ctx.getRequestContextAttribute('office.code')",
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			store, err := policystore.New("gpdb_dev")
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Install(raw, nil); err != nil {
				t.Fatal(err)
			}
			got, err := store.Evaluate(model.AccessRequest{User: "alice", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "identity_10"}}})
			if err != nil || got.IsAllowed || !got.IsAccessDetermined || got.Reason != "JavaScript execution is disabled" ||
				got.PolicyID != 61010 || got.PolicyVersion == nil || *got.PolicyVersion != 1 {
				t.Fatalf("unexpected decision for %s: %+v, %v", key, got, err)
			}
		})
	}
}
