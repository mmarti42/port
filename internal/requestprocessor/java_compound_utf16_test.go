package requestprocessor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/jtext"
)

func hexUnits(s string) string {
	var b strings.Builder
	for _, unit := range jtext.Units(s) {
		fmt.Fprintf(&b, "%04x", unit)
	}
	return b.String()
}

func fromHexUnits(t *testing.T, s string) string {
	t.Helper()
	pairs, err := hex.DecodeString(s)
	if err != nil || len(pairs)%2 != 0 {
		t.Fatalf("invalid fixture units %q", s)
	}
	units := make([]uint16, len(pairs)/2)
	for j := range units {
		units[j] = uint16(pairs[2*j])<<8 | uint16(pairs[2*j+1])
	}
	return jtext.FromUnits(units)
}

// Keep the same row representation as CompoundUTF16Oracle.observeInput.
func compoundObservation(t *testing.T, find, whole JavaPattern, value string) string {
	t.Helper()
	var observed strings.Builder
	re := find.rule.utf16Regex
	_, encoded := lookbehindUnits(value)
	m, err := re.FindRunesMatch(encoded)
	for m != nil && err == nil {
		for i := 0; i <= find.rule.groups; i++ {
			g := m.GroupByNumber(i)
			if g == nil || len(g.Captures) == 0 {
				observed.WriteString("-1:-1,")
			} else {
				fmt.Fprintf(&observed, "%d:%d,", g.Index, g.Index+g.Length)
			}
		}
		observed.WriteByte(';')
		m, err = re.FindNextMatch(m)
	}
	if err != nil {
		if !IsJavaMatchBoundsError(err) {
			t.Fatal(err)
		}
		observed.WriteByte('!')
	}
	yes, err := whole.Matches(value)
	switch {
	case IsJavaMatchBoundsError(err):
		observed.WriteString("|!")
	case err != nil:
		t.Fatal(err)
	default:
		fmt.Fprintf(&observed, "|%t", yes)
	}
	for _, all := range []bool{false, true} {
		text, err := find.Replace(value, find.rule.replacement, all)
		observed.WriteByte('|')
		switch {
		case IsJavaMatchBoundsError(err):
			observed.WriteByte('!')
		case err != nil:
			t.Fatal(err)
		default:
			observed.WriteString(hexUnits(text))
		}
	}
	mapping := mapper{rules: []replacementRule{find.rule}}
	mapped, err := mapping.transform(value)
	if err != nil {
		t.Fatal(err)
	}
	observed.WriteByte('|')
	observed.WriteString(hexUnits(mapped))
	return observed.String()
}

func TestCompoundUTF16Input(t *testing.T) {
	checkCompoundUTF16(t, "compound_utf16.json", 72, 266, 0, 7)
}

func TestSupplementaryLiteralsOnUnpairedInput(t *testing.T) {
	checkCompoundUTF16(t, "supplementary_utf16.json", 70, 491, 0, 8)
}

func TestCompoundWordBoundaries(t *testing.T) {
	checkCompoundUTF16(t, "word_boundaries.json", 20, 169, 538, 100)
}

func TestGraphemeAtomsOnUnpairedInput(t *testing.T) {
	checkCompoundUTF16(t, "grapheme_units.json", 20, 529, 0, 4)
}

func TestCompoundGraphemeBoundaries(t *testing.T) {
	checkCompoundUTF16(t, "grapheme_boundaries.json", 136, 517, 125, 253)
}

func TestCanonicalAtomsOnUnpairedInput(t *testing.T) {
	checkCompoundUTF16(t, "canonical_units.json", 41, 380, 0, 31)
}

func TestGraphemeLookbehindUTF16(t *testing.T) {
	checkCompoundUTF16(t, "grapheme_behind.json", 43, 420, 0, 212)
}

func TestWrappedLookbehindUTF16(t *testing.T) {
	checkCompoundUTF16(t, "lookbehind_overflow.json", 26, 532, 0, 249)
}

func TestWrappedLookbehindWindows(t *testing.T) {
	checkCompoundUTF16(t, "lookbehind_windows.json", 61, 450, 573, 488)
}

func checkCompoundUTF16(t *testing.T, filename string, patterns, unpaired, scalarInputs, controls int) {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/apache/requestprocessor/" + filename)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Inputs         []string
		Patterns       []struct{ Source, SHA256 string }
		ScalarControls []struct {
			Source, Input, Match, Output string
			Found                        bool
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	inputs := make([]string, len(f.Inputs))
	isolated := 0
	for i, s := range f.Inputs {
		inputs[i] = fromHexUnits(t, s)
		if jtext.HasUnpaired(inputs[i]) {
			isolated++
		}
	}
	if len(f.Patterns) != patterns || isolated != unpaired || len(inputs)-isolated != scalarInputs || len(f.ScalarControls) != controls {
		t.Fatal("review Java corpus coverage")
	}
	for _, row := range f.Patterns {
		t.Run(row.Source, func(t *testing.T) {
			find, err := compileRuleWithUnitInput(row.Source, false, true)
			if err != nil {
				t.Fatal(err)
			}
			whole, err := compileRuleWithUnitInput(row.Source, true, true)
			if err != nil {
				t.Fatal(err)
			}
			if find.utf16Regex == nil || whole.utf16Regex == nil {
				t.Fatalf("missing UTF-16 matcher for %d JDK inputs", len(inputs))
			}
			find.replacement = "<$0>"
			if find.groups > 0 {
				find.replacement = "<$0/$1>"
			}
			digest := sha256.New()
			for _, value := range inputs {
				fmt.Fprintln(digest, compoundObservation(t, JavaPattern{find}, JavaPattern{whole}, value))
			}
			if got := hex.EncodeToString(digest.Sum(nil)); got != row.SHA256 {
				t.Errorf("UTF-16 observations %s; JDK %s", got, row.SHA256)
			}
		})
	}
	for _, c := range f.ScalarControls {
		p, err := CompileJavaPattern(c.Source, false)
		if err != nil {
			t.Fatal(err)
		}
		input := fromHexUnits(t, c.Input)
		match, found, err := p.Find(input)
		if err != nil || found != c.Found || hexUnits(match) != c.Match {
			t.Errorf("%s %s: Find = %s,%t,%v", c.Source, c.Input, hexUnits(match), found, err)
		}
		out, err := p.Replace(input, "<$0>", true)
		if err != nil || hexUnits(out) != c.Output {
			t.Errorf("%s %s: Replace = %s,%v, JDK %s", c.Source, c.Input, hexUnits(out), err, c.Output)
		}
	}
	t.Logf("%d JDK/Ranger observations and %d scalar controls", len(f.Patterns)*len(inputs), len(f.ScalarControls))
}
