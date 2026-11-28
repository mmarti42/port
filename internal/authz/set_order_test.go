package authz

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

// These complete responses come from the release RangerEmbeddedAuthorizer.
// The Docker oracle evaluates the public fixtures again on both runtimes.
func TestColumnSetResponses(t *testing.T) {
	data, err := os.ReadFile("../../testdata/greenplum/embedded/set_order.json")
	if err != nil {
		t.Fatal(err)
	}
	store, err := policystore.New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Install(data, nil); err != nil {
		t.Fatal(err)
	}
	ctx := &Context{ServiceName: "gpdb_dev", AccessTime: 1700000000000}
	resource := &Resource{Name: "table:g/s/t", SubResources: []string{"column:a", "column:b", "column:a"}}
	result, err := Authorize(store.View(), "gpdb_dev", Request{
		RequestID: "columns", Context: ctx, User: &User{Name: "reader"}, Access: &Access{Resource: resource, Permissions: []string{"select"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	expect := func(actual any, expected string) {
		t.Helper()
		b, err := json.Marshal(actual)
		if err != nil {
			t.Fatal(err)
		}
		var got, want any
		if err = json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal([]byte(expected), &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %s\nwant %s", b, expected)
		}
	}
	expect(result, `{"requestId":"columns","decision":"ALLOW","permissions":{"select":{
		"permission":"select","access":{"decision":"ALLOW","policy":{"id":802,"version":2}},
		"subResources":{
			"column:a":{"access":{"decision":"ALLOW","policy":{"id":801,"version":2}},"dataMask":{"maskType":"MASK_NONE","policy":{"id":803,"version":4}}},
			"column:b":{"access":{"decision":"ALLOW","policy":{"id":802,"version":2}}}
		}}}}`)
	acl, err := GetResourcePermissions(store.View(), "gpdb_dev", ResourcePermissionsRequest{Resource: resource, Context: ctx})
	if err != nil {
		t.Fatal(err)
	}
	expect(acl, `{"resource":{"name":"table:g/s/t","subResources":["column:b","column:a"]}}`)
	if len(resource.SubResources) != 3 {
		t.Fatal("modified the input descriptor")
	}
}
