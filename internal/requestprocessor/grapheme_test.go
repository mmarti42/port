package requestprocessor

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"unicode/utf16"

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
	mismatches, compileErrors, searchErrors := 0, 0, 0
	for i, row := range corpus.Cases {
		p, ok := compiled[row.Pattern]
		if !ok {
			p, err = CompileJavaPattern(row.Pattern, false)
			compiled[row.Pattern] = p
			invalid[row.Pattern] = err
		}
		if row.Unsupported {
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
			searchErrors++
			if !errors.Is(err, ErrUnsupportedRegex) {
				t.Fatalf("missing UTF-16 search error for %q/%U", row.Pattern, []rune(row.Input))
			}
			reportPatternDifference(t, "graphemes", i, row.Pattern, row.Input, row.ExpectedUTF16, err)
			continue
		}
		positions := graphemeMatchPositions(t, p.rule, row.Input)
		if err != nil || !slices.Equal(utf16.Encode([]rune(got)), row.ExpectedUTF16) || !slices.Equal(positions, row.Positions) {
			if mismatches < 10 {
				t.Errorf("%q %U: got %q %v (%v); expected UTF16 %v %v", row.Pattern, []rune(row.Input), got, positions, err, row.ExpectedUTF16, row.Positions)
			}
			mismatches++
		}
	}
	t.Logf("%d Ranger/Pattern observations, %d mismatches", len(corpus.Cases), mismatches)
	if corpus.JavaVersion != "17.0.21+9" || len(corpus.Cases) != 8749 || compileErrors != 52 || searchErrors != 31 {
		t.Fatalf("unexpected corpus %s: %d cases, %d compile errors, %d search errors", corpus.JavaVersion, len(corpus.Cases), compileErrors, searchErrors)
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
	if _, _, err := compound.Find("👩ः‍👧"); !errors.Is(err, ErrUnsupportedRegex) {
		t.Errorf("find at a surrogate half: %v", err)
	}
	if _, err := compound.Matches("👩ः‍👧"); !errors.Is(err, ErrUnsupportedRegex) {
		t.Errorf("search at a surrogate half: %v", err)
	}
	full, err := CompileJavaPattern("\\X\\X", true)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := full.Matches("👩ः‍👧"); err != nil || ok {
		t.Fatalf("whole match should reject exactly: %v %v", ok, err)
	}
}

func graphemeMatchPositions(t *testing.T, rule replacementRule, value string) []int {
	t.Helper()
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
