package model

import (
	"encoding/json"
	"github.com/mmarti42/port/internal/jtext"
	"testing"
)

func TestPrincipalInputRoundTrip(t *testing.T) {
	raw := []byte(`{"user":"u\ud800","userRoles":["r\udc00"],"userGroups":["g\ud801","g\ufffd"],"resource":{"elements":{"database":"d\ud801"},"ownerUser":"u\ud800"}}`)
	var r AccessRequest
	if err := r.DecodeStrict(raw); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if r.User != jtext.FromUnits([]uint16{'u', 0xd800}) || r.Resource.OwnerUser == nil || *r.Resource.OwnerUser != r.User || r.Resource.Elements["database"] != jtext.FromUnits([]uint16{'d', 0xd801}) || len(r.UserGroups) != 2 || r.UserGroups[0] == r.UserGroups[1] || r.UserRoles[0] != jtext.FromUnits([]uint16{'r', 0xdc00}) {
			t.Fatal("principal identity lost")
		}
		next, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err = r.DecodeStrict(next); err != nil {
			t.Fatal(err)
		}
	}
}
