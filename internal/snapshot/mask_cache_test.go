package snapshot

import (
	"bytes"
	"strings"
	"testing"
)

func TestCachedMaskDefaultsOnlyTouchPolicyItems(t *testing.T) {
	const input = `{"policies":[{"dataMaskPolicyItems":[{"dataMaskInfo":null},null,{"dataMaskInfo":{"hint":null}}],"options":{"dataMaskInfo":null}}],"securityZones":{"\ud800":{"policies":[{"dataMaskPolicyItems":[{"dataMaskInfo":null}]}]}},"tagPolicies":{"policies":[{"dataMaskPolicyItems":[{"dataMask\u0049nfo":null}]}]},"number":9007199254740993}`
	raw := []byte(input)
	got, err := CacheMaskDefaults(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.NewReplacer(`"dataMaskInfo":null}]`, `"dataMaskInfo":{  }}]`, `"dataMaskInfo":null},null`, `"dataMaskInfo":{  }},null`,
		`"dataMask\u0049nfo":null`, `"dataMask\u0049nfo":{  }`).Replace(input)
	if string(got) != want || string(raw) != input {
		t.Fatalf("cached %s; input %s", got, raw)
	}
	again, err := CacheMaskDefaults(got)
	if err != nil || !bytes.Equal(again, got) {
		t.Fatalf("second normalization: %s, %v", again, err)
	}
}
