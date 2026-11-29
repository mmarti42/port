package pdprest

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/snapshot"
)

func TestCrossFieldStringIdentity(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/cross-field-identity", "http.json", 122, false)
}

func TestReservedContextFieldsDoNotAcquireCallerIdentities(t *testing.T) {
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
			err = store.Install(raw, nil)
			if err == nil || !strings.Contains(err.Error(), "comparing identities of two Java string objects is unsupported") {
				t.Fatalf("expected reserved reference diagnostic, got %v", err)
			}
		})
	}
}
