package authz

import (
	"encoding/json"
	"testing"
)

func TestNullAccessKeepsProgrammaticValueInterface(t *testing.T) {
	var wire MultiRequest
	if err := json.Unmarshal([]byte(`{"accesses":[null,{}]}`), &wire); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label  string
		access Access
		want   string
	}{
		{"JSON null", wire.Accesses[0], "AUTHZ-400-00-004: missing access info"},
		{"JSON empty object", wire.Accesses[1], "AUTHZ-400-00-005: missing resource info"},
		{"Go zero value", Access{}, "AUTHZ-400-00-005: missing resource info"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			if err := validateAccess(&tc.access); err == nil || err.Error() != tc.want {
				t.Fatal(err)
			}
		})
	}
	// Reusing a decoded value cannot retain the previous wire-null marker.
	if err := json.Unmarshal([]byte(`{}`), &wire.Accesses[0]); err != nil {
		t.Fatal(err)
	}
	if err := validateAccess(&wire.Accesses[0]); err == nil || err.Error() != "AUTHZ-400-00-005: missing resource info" {
		t.Fatal(err)
	}
}
