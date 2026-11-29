package kerberos

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/requestprocessor"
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
	const source = `(?:a?b)+b|a\b{g}\p{M}`
	_, patternErr := requestprocessor.CompileJavaPattern(source, false)
	rules, err := NewNameRules("RULE:[1:$1]s/"+source+"/x/", "PDP.TEST")
	if errors.Is(patternErr, requestprocessor.ErrUnsupportedRegex) {
		if rules != nil || !errors.Is(err, requestprocessor.ErrUnsupportedRegex) {
			t.Fatalf("expected rule installation to propagate the compiler error, got %v, %v", rules, err)
		}
	} else if err != nil {
		t.Fatal(err)
	} else if got, err := rules.Map("baba@PDP.TEST"); err != nil || got != "baba" {
		t.Fatalf("Hadoop mapped the principal to baba, got %q, %v", got, err)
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
