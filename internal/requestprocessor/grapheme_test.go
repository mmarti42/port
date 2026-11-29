package requestprocessor

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/requestprocessor/regexp2"
)

func TestGraphemeOffsetsAndRangerResults(t *testing.T) {
	file, err := os.Open("../../testdata/apache/requestprocessor/graphemes.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var corpus struct {
		JavaVersion string
		Cases       []struct {
			Pattern, Input string
			ExpectedUTF16  []uint16
			SearchBoundary bool
			Positions      []int
			Unsupported    bool
		}
	}
	if err = json.NewDecoder(reader).Decode(&corpus); err != nil {
		t.Fatal(err)
	}
	compiled := map[string]*JavaPattern{}
	invalid := map[string]error{}
	mismatches, compileErrors, supplementarySearches := 0, 0, 0
	for i, row := range corpus.Cases {
		p, ok := compiled[row.Pattern]
		if !ok {
			p, err = CompileJavaPattern(row.Pattern, false)
			compiled[row.Pattern] = p
			invalid[row.Pattern] = err
		}
		// The recorded flag identifies all original limitation probes. The
		// two compound boundary patterns still require mutable Matcher.last.
		if row.Unsupported && strings.Contains(row.Pattern, `\b{g}`) {
			compileErrors++
			if !errors.Is(invalid[row.Pattern], ErrUnsupportedRegex) {
				t.Fatalf("missing diagnostic %q", row.Pattern)
			}
			reportPatternDifference(t, "graphemes", i, row.Pattern, row.Input, row.ExpectedUTF16, invalid[row.Pattern])
			continue
		}
		if invalid[row.Pattern] != nil {
			t.Fatal(invalid[row.Pattern])
		}
		got, err := p.Replace(row.Input, "<$0>", true)
		if row.SearchBoundary {
			supplementarySearches++
		}
		positions := javaMatchPositions(t, p.rule, row.Input)
		if err != nil || !slices.Equal(jtext.Units(got), row.ExpectedUTF16) || !slices.Equal(positions, row.Positions) {
			if mismatches < 10 {
				t.Errorf("%q %U: got %q %v (%v); expected UTF16 %v %v", row.Pattern, []rune(row.Input), got, positions, err, row.ExpectedUTF16, row.Positions)
			}
			mismatches++
		}
	}
	t.Logf("%d Ranger/Pattern observations, %d mismatches", len(corpus.Cases), mismatches)
	if corpus.JavaVersion != "17.0.21+9" || len(corpus.Cases) != 8749 || compileErrors != 26 || supplementarySearches != 31 {
		t.Fatalf("unexpected corpus %s: %d cases, %d compile errors, %d supplementary searches", corpus.JavaVersion, len(corpus.Cases), compileErrors, supplementarySearches)
	}
}

func TestGraphemeJavaPatternOperations(t *testing.T) {
	boundary, err := CompileJavaPattern("\\b{g}", false)
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := boundary.Find("👩‍👧")
	if err != nil || !found || got != "" {
		t.Fatalf("boundary find: %q %v %v", got, found, err)
	}
	if got, err := boundary.Replace("👩‍👧", "|", false); err != nil || got != "|👩‍👧" {
		t.Fatalf("first boundary: %q %v", got, err)
	}
	if _, err := boundary.Replace("x", "$1", true); !IsInvalidJavaReplacement(err) {
		t.Fatalf("absent capture: %v", err)
	}
	whole, err := CompileJavaPattern("\\b{g}", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"", "👩‍👧", "x"} {
		if match, err := whole.Matches(v); err != nil || match != (v == "") {
			t.Fatalf("whole boundary %q: %v %v", v, match, err)
		}
	}
	compound, err := CompileJavaPattern("\\X\\X", false)
	if err != nil {
		t.Fatal(err)
	}
	if got, found, err := compound.Find("👩ः‍👧"); err != nil || !found || hexUnits(got) != "dc690903200d" {
		t.Errorf("find at a surrogate half: %s, %v, %v", hexUnits(got), found, err)
	}
	if ok, err := compound.Matches("👩ः‍👧"); err != nil || !ok {
		t.Errorf("search at a surrogate half: %v, %v", ok, err)
	}
	full, err := CompileJavaPattern("\\X\\X", true)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := full.Matches("👩ः‍👧"); err != nil || ok {
		t.Fatalf("whole match should reject exactly: %v %v", ok, err)
	}
}

func TestGraphemeRepeatedLookbehindCompile(t *testing.T) {
	for _, source := range []string{`(?<=(?:\X|ab){2})a`, `(?<=(?:\X){2})a`, `(?<!(?<g>\X){2})a`} {
		if _, err := CompileJavaPattern(source, false); err == nil || errors.Is(err, ErrUnsupportedRegex) {
			t.Errorf("%s should have the JDK invalid-width result, got %v", source, err)
		}
	}
}

func javaMatchPositions(t *testing.T, rule replacementRule, value string) []int {
	t.Helper()
	if rule.needsUTF16Input && rule.utf16Regex != nil {
		_, units := lookbehindUnits(value)
		var positions []int
		hit, err := rule.utf16Regex.FindRunesMatch(units)
		for hit != nil && err == nil {
			positions = append(positions, hit.Index, hit.Index+hit.Length)
			hit, err = rule.utf16Regex.FindNextMatch(hit)
		}
		if err != nil {
			t.Fatal(err)
		}
		return positions
	}
	indices := []int{0}
	for _, c := range value {
		indices = append(indices, indices[len(indices)-1]+utf16.RuneLen(c))
	}
	var matches []int
	var re *regexp2.Regexp
	if rule.graphemeBoundary {
		matches = []int{0, 0}
		re = clusterMatcher()
	} else {
		re = rule.regex
	}
	m, err := re.FindStringMatch(value)
	for m != nil && err == nil {
		start, end := indices[m.Index], indices[m.Index+m.Length]
		if rule.graphemeBoundary {
			start = end
		}
		matches = append(matches, start, end)
		m, err = re.FindNextMatch(m)
	}
	if err != nil {
		t.Fatal(err)
	}
	return matches
}
