package kerberos

import (
	"encoding/json"
	"os"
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
	if _, err := NewNameRules("RULE:[1:$1]s/(?c)(?<=(?:[é]|a))X/x/", "PDP.TEST"); err == nil {
		t.Fatal("published unsupported compound CANON_EQ lookbehind")
	}
	r, err := NewNameRules("RULE:[1:$1]s//x/g DEFAULT", "PDP.TEST")
	if err != nil {
		t.Fatal(err)
	}
	if name, err := r.Map("😀@PDP.TEST"); err == nil || name != "" {
		t.Fatalf("expected explicit UTF-16 substitution diagnostic, got %q, %v", name, err)
	}
}
