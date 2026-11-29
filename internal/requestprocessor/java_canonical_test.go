package requestprocessor

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"github.com/mmarti42/port/internal/jtext"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestCanonicalOracle(t *testing.T) {
	zero, err := CompileJavaPattern(`(?c)\B`, false)
	if err != nil || zero.rule.zeroWidth == nil {
		t.Fatal("canonical flag changed word-boundary semantics", err)
	}
	_, positions, err := zero.rule.zeroPositions("𐐀😀a", false)
	if err != nil || !slices.Equal(positions, []int{1, 3}) {
		t.Fatalf("word boundaries %v (%v)", positions, err)
	}
	if s, err := zero.Replace("𐐀😀a", "$0", true); err != nil || s != "𐐀😀a" {
		t.Fatalf("identity mapping %q (%v)", s, err)
	}
	file, err := os.Open("../../testdata/apache/requestprocessor/canonical_cases.json.gz")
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
		Masks []string
		Whole map[string]int
		Cases []struct {
			Pattern, Input                   string
			Positions                        []int
			Matches, Unpaired, FirstUnpaired bool
			Mapped                           []uint16
		}
	}
	if err = json.NewDecoder(reader).Decode(&corpus); err != nil {
		t.Fatal(err)
	}
	data := canonical17()
	if data.JavaVersion != "17.0.21+9" || data.MaxLength != 4 || len(data.Sequences) != 24311 || len(corpus.Whole) != len(data.Sequences) {
		t.Fatal("incomplete canonical index or reference")
	}
	for _, text := range []string{"é", "Ǻ", "각", "각", "Ǻ"} {
		if _, ok := data.Sequences[text]; !ok {
			t.Fatalf("missing %q", text)
		}
	}
	for i, pattern := range corpus.Masks {
		re, err := CompileJavaPattern(pattern, true)
		if err != nil {
			t.Fatal(pattern, err)
		}
		for text, mask := range corpus.Whole {
			if _, ok := data.Sequences[text]; !ok {
				t.Fatal("unexpected JDK sample", text)
			}
			matched, err := re.Matches(text)
			if err != nil || matched != (mask&(1<<i) != 0) {
				t.Fatalf("%s %U matched=%v err=%v Java=%d", pattern, []rune(text), matched, err, mask)
			}
		}
	}
	failures, compileBoundaries, searchBoundaries, unpaired := 0, 0, 0, 0
	var name string
	var find, whole *JavaPattern
	var compileErr error
	for i, tc := range corpus.Cases {
		if tc.Pattern != name {
			name = tc.Pattern
			find, compileErr = CompileJavaPattern(name, false)
			if compileErr == nil {
				whole, err = CompileJavaPattern(name, true)
				if err != nil {
					t.Fatal(err)
				}
			}
		}
		if compileErr != nil {
			if !errors.Is(compileErr, ErrUnsupportedRegex) || name != "(?c)(?<=(?:[é]|x))x" {
				t.Fatalf("%s: %v", name, compileErr)
			}
			compileBoundaries++
			reportPatternDifference(t, "canonical_cases", i, name, tc.Input, tc.Mapped, compileErr)
			continue
		}
		matched, wholeErr := whole.Matches(tc.Input)
		mapped, mapErr := find.Replace(tc.Input, "<$0>", true)
		_, found, findErr := find.Find(tc.Input)
		units := utf16.Encode([]rune(tc.Input))
		lowRisk := strings.Contains(name, `[^x](?-c:\p{M})`)
		crossesPair := func(a, b int) bool {
			if lowRisk {
				for _, u := range units[a:b] {
					if u >= 0xd800 && u <= 0xdbff {
						return true
					}
				}
			}
			return false
		}
		firstEnd := len(units)
		if len(tc.Positions) > 0 {
			firstEnd = tc.Positions[0]
		}
		firstBoundary := crossesPair(0, firstEnd)
		start := 0
		mappedBoundary := false
		for i := 0; i < len(tc.Positions); i += 2 {
			mappedBoundary = mappedBoundary || crossesPair(start, tc.Positions[i])
			start = tc.Positions[i+1]
		}
		mappedBoundary = mappedBoundary || crossesPair(start, len(units))
		if tc.Unpaired {
			unpaired++
		}
		mappingOK := mapErr == nil && slices.Equal(jtext.Units(mapped), tc.Mapped)
		if mappedBoundary {
			searchBoundaries++
			mappingOK = errors.Is(mapErr, ErrUnsupportedRegex)
			reportPatternDifference(t, "canonical_cases", i, name, tc.Input, tc.Mapped, mapErr)
		}
		findOK := findErr == nil && found == (len(tc.Positions) > 0)
		if firstBoundary {
			findOK = errors.Is(findErr, ErrUnsupportedRegex)
		}
		if find.rule.canonicalLeaf != nil {
			var offsets []int
			_, hits := find.rule.canonicalLeaf.search(tc.Input, false)
			for _, hit := range hits {
				offsets = append(offsets, hit.from, hit.to)
			}
			findOK = findOK && slices.Equal(offsets, tc.Positions)
			identity, idErr := find.Replace(tc.Input, "$0", true)
			mappingOK = mappingOK && idErr == nil && identity == tc.Input
		} else if !mappedBoundary {
			indices := []int{0}
			for _, r := range tc.Input {
				indices = append(indices, indices[len(indices)-1]+utf16.RuneLen(r))
			}
			var offsets []int
			m, e := find.rule.regex.FindStringMatch(tc.Input)
			for m != nil && e == nil {
				offsets = append(offsets, indices[m.Index], indices[m.Index+m.Length])
				m, e = find.rule.regex.FindNextMatch(m)
			}
			findOK = findOK && e == nil && slices.Equal(offsets, tc.Positions)
		}
		if !mappingOK || !findOK || matched != tc.Matches || wholeErr != nil {
			failures++
			if failures < 12 {
				t.Errorf("%s %U; Go whole=%v find=%v %v mapped=%q %v; Java whole=%v offsets=%v mapped=%v; expected bounds %v/%v", name, []rune(tc.Input), matched, found, findErr, mapped, mapErr, tc.Matches, tc.Positions, tc.Mapped, firstBoundary, mappedBoundary)
			}
		}
	}
	t.Logf("%d whole matches; %d focused cases, %d compile boundaries, %d search boundaries (plus %d exact unpaired outputs), %d mismatches", len(corpus.Whole)*len(corpus.Masks), len(corpus.Cases), compileBoundaries, searchBoundaries, unpaired, failures)
	if failures != 0 || len(corpus.Cases) != 4872 || compileBoundaries != 0 || searchBoundaries != 25 || unpaired != 105 {
		t.Fail()
	}
}
