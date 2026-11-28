package authz

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

func TestContinuedGreenplumPrincipal(t *testing.T) {
	read := func(file string, target any) {
		t.Helper()
		data, err := os.ReadFile("../../testdata/greenplum/requestprocessor/" + file)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, target); err != nil {
			t.Fatal(err)
		}
	}
	var suite struct {
		Service, Roles json.RawMessage
		Requests       []json.RawMessage
	}
	var expected []any
	read("continued_principals.json", &suite)
	read("continued_principal_results.json", &expected)
	if len(suite.Requests) != len(expected) {
		t.Fatal("Java observation count differs from input count")
	}
	store, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{NameTransformation: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InstallDocuments(policystore.Documents{Policies: suite.Service, Roles: suite.Roles, UserStore: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	for i, raw := range suite.Requests {
		var result any
		if bytes.Contains(raw, []byte(`"accesses"`)) {
			var input MultiRequest
			if err := json.Unmarshal(raw, &input); err != nil {
				t.Fatal(err)
			}
			result, err = AuthorizeMulti(store.View(), "gpdb_dev", input)
		} else {
			var input Request
			if err := json.Unmarshal(raw, &input); err != nil {
				t.Fatal(err)
			}
			result, err = Authorize(store.View(), "gpdb_dev", input)
		}
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		got, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		var value any
		if err := json.Unmarshal(got, &value); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(value, expected[i]) {
			t.Errorf("%s: got %s; Java %v", raw, got, expected[i])
		}
	}
}
