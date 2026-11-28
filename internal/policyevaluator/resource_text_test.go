package policyevaluator

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/model"
)

func TestResourceTextAgainstCommonsLang(t *testing.T) {
	data, err := os.ReadFile("../../testdata/greenplum/resource-folding/text.json")
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Strings jtext.Names
		Results []string
	}
	if err := json.Unmarshal(data, &suite); err != nil || len(suite.Strings) != len(suite.Results) {
		t.Fatalf("invalid fixture: %v", err)
	}
	for i, expected := range suite.Strings {
		row, err := base64.StdEncoding.DecodeString(suite.Results[i])
		if err != nil || len(row) != len(suite.Strings) {
			t.Fatalf("invalid comparison row %d: %v", i, err)
		}
		for j, value := range suite.Strings {
			for bit, kind := range []patternKind{exactPattern, prefixPattern, suffixPattern, exactPattern, prefixPattern, suffixPattern} {
				p := resourcePattern{kind: kind, ignoreCase: bit >= 3, template: expressionTemplate{text: expected}}
				got, err := p.matches(value, model.AccessRequest{})
				want := row[j]&(1<<bit) != 0
				if err != nil || got != want {
					t.Errorf("pattern %q, value %q, kind %v, ignoreCase %v: got %v (%v), want %v", expected, value, kind, p.ignoreCase, got, err, want)
				}
			}
		}
	}
}
