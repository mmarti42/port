package authz

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

func TestNativeRequestOwnership(t *testing.T) {
	policies, err := os.ReadFile("../../testdata/greenplum/requestscripts/string-identities/policies.json")
	if err != nil {
		t.Fatal(err)
	}
	store, err := policystore.New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Install(policies, nil); err != nil {
		t.Fatal(err)
	}
	const body = `{"user":{"name":"alice","stringIdentity":"same"},"access":{"action":"alice","stringIdentity":"same","resource":{"name":"database:identity_2"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev","nativeContextStrings":{"left":1}},"origins":{"user":1,"action":1}}`
	raw := []byte(body)
	request, err := DecodeNativeRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	check := func(r NativeRequest) {
		t.Helper()
		got, err := r.Authorize(store.View(), "gpdb_dev")
		if err != nil || got.Decision != "DENY" || got.Reason != "JavaScript execution is disabled" || got.Permissions["select"].Access.Policy.ID != 61002 {
			t.Fatalf("expected a script policy denial, got %+v %v", got, err)
		}
	}
	clear(raw)
	shared := request.WithStrings(NativeStrings{Action: request.UserName()})
	check(shared)
	check(request)
	check(shared.WithStrings(NativeStrings{Action: NewNativeString("alice")}))
	check(shared)

	encoded, err := json.Marshal(shared)
	if err != nil || bytes.Contains(encoded, []byte("Identity")) {
		t.Fatalf("DTO serialization: %s %v", encoded, err)
	}
	rebuilt := shared
	if err := json.Unmarshal(encoded, &rebuilt); err != nil {
		t.Fatal(err)
	}
	check(rebuilt)
	if err := json.Unmarshal([]byte(`{"access":{"action":[]}}`), &rebuilt); err == nil {
		t.Fatal("expected invalid typed DTO")
	}
	check(rebuilt)
	check(shared)

	var dto Request
	if err := json.Unmarshal([]byte(body), &dto); err != nil {
		t.Fatal(err)
	}
	value := NewNativeString("alice")
	got, err := AuthorizeWithStrings(store.View(), "gpdb_dev", dto, NativeStrings{UserName: value, Action: value})
	if err != nil || got.Decision != "DENY" || got.Reason != "JavaScript execution is disabled" {
		t.Fatalf("explicit programmatic assignment: %+v %v", got, err)
	}
	dto.Access.Action = dto.User.Name
	if got, err := Authorize(store.View(), "gpdb_dev", dto); err != nil || got.Reason != "JavaScript execution is disabled" || got.Decision != "DENY" {
		t.Fatalf("mutable DTO: %+v %v", got, err)
	}
}

func TestNativeStringConstruction(t *testing.T) {
	for _, raw := range []string{`{}`, `{"user":{}}`, `{"user":{"name":null}}`} {
		r, err := DecodeNativeRequest([]byte(raw))
		if err != nil || r.UserName().id.Known() {
			t.Fatalf("absent Java String: %s %v", raw, err)
		}
	}
	r, err := DecodeNativeRequest([]byte(`{"user":{"name":""},"context":{"additionalInfo":{"left":"original"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if same, known := r.UserName().id.Same(model.FreshJavaString("")); !same || !known {
		t.Fatal("decoded empty JSON String lost its canonical reference")
	}
	if same, known := NewNativeString("").id.Same(r.UserName().id); same || !known {
		t.Fatal("explicit new String(empty) should have a different reference")
	}
	value := NewNativeString("replacement")
	fields := map[string]NativeString{"left": value}
	changed := r.WithStrings(NativeStrings{AdditionalInfo: fields})
	fields["left"] = NewNativeString("other")
	if changed.input.Context.AdditionalInfo["left"] != "replacement" || r.input.Context.AdditionalInfo["left"] != "original" {
		t.Fatal("additionalInfo retained the caller's map or modified the source")
	}
	if same, known := changed.input.Context.contextStringOrigins().Attributes["left"].Same(value.id); !known || !same {
		t.Fatal("context value and reference were separated")
	}
	surrogate, err := DecodeNativeRequest([]byte(`{"context":{"additionalInfo":{"left":"\ud800"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(surrogate)
	if err != nil || !bytes.Contains(encoded, []byte(`\ud800`)) {
		t.Fatalf("lost UTF-16 text in the typed DTO: %s %v", encoded, err)
	}
}
