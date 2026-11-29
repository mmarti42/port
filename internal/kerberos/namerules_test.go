package kerberos

import (
	"encoding/json"
	"github.com/mmarti42/port/internal/jtext"
	"os"
	"slices"
	"testing"
)

func TestHadoopNameRules(t *testing.T) {
	b, err := os.ReadFile("../../testdata/greenplum/kerberos/names.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Rules   string
		Invalid bool
		Names   map[string]string
	}
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		t.Run(row.Rules, func(t *testing.T) {
			rules, err := NewNameRules(row.Rules, "PDP.TEST")
			if (err != nil) != row.Invalid {
				t.Fatalf("compile: %v, invalid=%v", err, row.Invalid)
			}
			for principal, want := range row.Names {
				got, err := rules.Map(principal)
				if err != nil || got != want {
					t.Errorf("%q: got %q, %v; want %q", principal, got, err, want)
				}
			}
		})
	}
}

func TestNameRulesReportRegexCompatibilityErrors(t *testing.T) {
	if _, err := NewNameRules(`RULE:[1:$1]s/(?=(a|ab)b)x|ab\b{g}/x/`, "PDP.TEST"); err == nil {
		t.Fatal("published unsupported compound grapheme boundary")
	}
	for _, tc := range []struct {
		rule  string
		first uint16
	}{{"RULE:[1:$1]s//X/g DEFAULT", 'X'}, {"RULE:[1:$1]s//X/g/L DEFAULT", 'x'}} {
		r, err := NewNameRules(tc.rule, "PDP.TEST")
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.Map("😀@PDP.TEST")
		if err != nil || !slices.Equal(jtext.Units(got), []uint16{tc.first, 0xd83d, tc.first, 0xde00, tc.first}) {
			t.Fatalf("%s: %x, %v", tc.rule, jtext.Units(got), err)
		}
	}
}
