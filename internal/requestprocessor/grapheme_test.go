package requestprocessor

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"slices"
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
		}
	}
	if err = json.NewDecoder(reader).Decode(&corpus); err != nil {
		t.Fatal(err)
	}
	compiled := map[string]*JavaPattern{}
	mismatches, supplementarySearches := 0, 0
	for _, row := range corpus.Cases {
		p, ok := compiled[row.Pattern]
		if !ok {
			p, err = CompileJavaPattern(row.Pattern, false)
			if err != nil {
				t.Fatalf("%q: %v", row.Pattern, err)
			}
			compiled[row.Pattern] = p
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
	if corpus.JavaVersion != "17.0.21+9" || len(corpus.Cases) != 8749 || supplementarySearches != 31 {
		t.Fatalf("unexpected corpus %s: %d cases, %d supplementary searches", corpus.JavaVersion, len(corpus.Cases), supplementarySearches)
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

func TestGraphemeSubmatchState(t *testing.T) {
	checkCompoundUTF16(t, "grapheme_groups.json", 129, 275, 307, 400)
	for _, source := range []string{`a(?=b)b\b{g}`, `(?<=a)b\b{g}`, `(?>a)b\b{g}`, `(?:ab)+\b{g}`} {
		t.Run(source, func(t *testing.T) {
			pattern, err := CompileJavaPattern(source, false)
			if err != nil {
				t.Fatalf("Ranger finds %q on ab, Go compilation returned %v", source, err)
			}
			if _, found, err := pattern.Find("ab"); err != nil || !found {
				t.Errorf("Ranger finds %q on ab, Go found=%t err=%v", source, found, err)
			}
		})
	}
}

func TestGraphemeNestedSubmatches(t *testing.T) {
	checkCompoundUTF16(t, "grapheme_nested.json", 951, 275, 307, 125)
	for _, tc := range []struct{ source, input, replacement, expected string }{
		{`(?=(a|ab)b)x|ab\b{g}`, "ab", "<$0/$1>", "<ab/a>"},
		{`(?:a|ab)+b|a\b{g}\p{M}`, "ab", "<$0>", "<ab>"},
		{`(?<=a)?b|a\b{g}\p{M}`, "ab", "<$0>", "a<b>"},
		{`(ab)?+\b{g}\p{M}`, "\r\n\u0301", "<$0/$1>", "\r\n<\u0301/>"},
	} {
		t.Run(tc.source, func(t *testing.T) {
			pattern, err := CompileJavaPattern(tc.source, false)
			if err != nil {
				t.Fatalf("JDK replaces %q with %q, Go compilation returned %v", tc.input, tc.expected, err)
			}
			if got, err := pattern.Replace(tc.input, tc.replacement, true); err != nil || got != tc.expected {
				t.Errorf("JDK %q, Go %q, err=%v", tc.expected, got, err)
			}
		})
	}
}

func TestGraphemeMemoizedLoop(t *testing.T) {
	const source = `(?:a?b)+b|a\b{g}\p{M}`
	pattern, err := CompileJavaPattern(source, false)
	if err != nil {
		t.Fatalf("JDK finds no match for %q on baba, Go compilation returned %v", source, err)
	}
	if _, found, err := pattern.Find("baba"); found || err != nil {
		t.Fatalf("JDK finds no match, Go found=%v err=%v", found, err)
	}
}

func TestGraphemeEmptyLoop(t *testing.T) {
	const source = `(?:a?|b){2,}x|ab\b{g}`
	pattern, err := CompileJavaPattern(source, false)
	if err != nil {
		t.Fatalf("JDK maps abaab to aba<ab> for %q, Go compilation returned %v", source, err)
	}
	if got, err := pattern.Replace("abaab", "<$0>", true); got != "aba<ab>" || err != nil {
		t.Fatalf("JDK aba<ab>, Go %q err=%v", got, err)
	}
	if _, err := pattern.Replace("aba", "<$0>", true); !IsJavaMatchBoundsError(err) {
		t.Fatalf("JDK replaceAll on aba raises a UTF-16 bounds error, got %v", err)
	}
}

func TestDeterministicEmptyGraphemeGroup(t *testing.T) {
	const source = `.{3}x|(?:){2}x|ab\b{g}`
	pattern, err := CompileJavaPattern(source, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := pattern.Replace("abcde", "<$0>", true); got != "<ab>cde" || err != nil {
		t.Fatalf("JDK <ab>cde, Go %q err=%v", got, err)
	}
}

func TestGraphemeNestedSubmatchLimits(t *testing.T) {
	const source = `.{3}x|(?:(a?)){2}x|ab\b{g}`
	pattern, err := CompileJavaPattern(source, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := pattern.Replace("abcde", "<$0/$1>", true); got != "<ab/>cde" || err != nil {
		t.Fatalf("JDK <ab/>cde, Go %q err=%v", got, err)
	}
}

func TestQuantifiedJavaLineEndingAtGraphemeBoundary(t *testing.T) {
	pattern, err := CompileJavaPattern(`\R+\b{g}`, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ input, expected string }{
		{"\r\n", "<\r\n>"}, {"alice\r\n", "alice<\r\n>"}, {"alice\r\nZ", "alice\r\nZ"},
	} {
		if got, err := pattern.Replace(tc.input, "<$0>", true); err != nil || got != tc.expected {
			t.Errorf("replace %q: got %q, %v; JDK %q", tc.input, got, err, tc.expected)
		}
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
