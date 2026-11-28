package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStringOriginsCannotBeSuppliedByJSON(t *testing.T) {
	var request AccessRequest
	if err := json.Unmarshal([]byte(`{"user":"true","action":"true","userStringIdentity":{"token":1},"actionStringIdentity":{"token":1},"UserStringIdentity":true,"ActionStringIdentity":true}`), &request); err != nil {
		t.Fatal(err)
	}
	if request.UserStringIdentity.Known() || request.ActionStringIdentity.Known() {
		t.Fatal("untrusted JSON supplied reference identity")
	}
	request.UserStringIdentity, request.ActionStringIdentity = JSONBooleanString(true), JSONBooleanString(true)
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(raw)), "stringidentity") {
		t.Fatal("in-memory identity leaked into JSON")
	}
	var roundtrip AccessRequest
	if err := json.Unmarshal(raw, &roundtrip); err != nil {
		t.Fatal(err)
	}
	if roundtrip.UserStringIdentity.Known() || roundtrip.ActionStringIdentity.Known() {
		t.Fatal("JSON roundtrip fabricated identity")
	}
	if same, known := FreshJavaString("true").Same(FreshJavaString("true")); !known || same {
		t.Fatal("independent nonempty allocations aliased")
	}
}
