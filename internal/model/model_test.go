package model

import (
	"encoding/json"
	"testing"
)

func TestMatcherOptions(t *testing.T) {
	var options StringOptions
	if err := json.Unmarshal([]byte(`{"wildCard":true,"ignoreCase":"false"}`), &options); err != nil {
		t.Fatal(err)
	}
	if options["wildCard"] != "true" || options["ignoreCase"] != "false" {
		t.Fatalf("unexpected matcher options: %#v", options)
	}
	if err := json.Unmarshal([]byte(`{"wildCard":{}}`), &options); err == nil {
		t.Fatal("accepted a nested object as a matcher option")
	}
}
