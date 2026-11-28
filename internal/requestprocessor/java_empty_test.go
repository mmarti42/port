package requestprocessor

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"unicode/utf16"
)

func TestUTF16AssertionOffsets(t *testing.T) {
	f, err := os.Open("../../testdata/apache/requestprocessor/empty_assertions.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var cases []struct {
		Pattern, Input                 string
		Positions                      []int
		Whole, Unpaired, FirstUnpaired bool
		Mapped, First                  []uint16
	}
	if err = json.NewDecoder(z).Decode(&cases); err != nil {
		t.Fatal(err)
	}
	var find, whole *JavaPattern
	name := ""
	failures, diagnostics, firstDiagnostics := 0, 0, 0
	for _, tc := range cases {
		if tc.Pattern != name {
			name = tc.Pattern
			find, err = CompileJavaPattern(tc.Pattern, false)
			if err != nil || find.rule.zeroWidth == nil {
				t.Fatalf("%q: missing assertion (%v)", name, err)
			}
			whole, err = CompileJavaPattern(tc.Pattern, true)
			if err != nil {
				t.Fatal(err)
			}
		}
		_, positions, err := find.rule.zeroPositions(tc.Input, false)
		got, replaceErr := find.Replace(tc.Input, "<$0>", true)
		first, firstErr := find.Replace(tc.Input, "<$0>", false)
		unchanged, emptyErr := find.Replace(tc.Input, "$0", true)
		matched, wholeErr := whole.Matches(tc.Input)
		capture, found, findErr := find.Find(tc.Input)
		goodReplacement := replaceErr == nil && slices.Equal(utf16.Encode([]rune(got)), tc.Mapped)
		if tc.Unpaired {
			diagnostics++
			goodReplacement = errors.Is(replaceErr, ErrUnsupportedRegex)
		}
		goodFirst := firstErr == nil && slices.Equal(utf16.Encode([]rune(first)), tc.First)
		if tc.FirstUnpaired {
			firstDiagnostics++
			goodFirst = errors.Is(firstErr, ErrUnsupportedRegex)
		}
		if err != nil || !slices.Equal(positions, tc.Positions) || matched != tc.Whole || wholeErr != nil || found != (len(tc.Positions) > 0) || capture != "" || findErr != nil || !goodReplacement || !goodFirst || emptyErr != nil || unchanged != tc.Input {
			failures++
			if failures < 12 {
				t.Errorf("%s %U Go positions=%v found=%v whole=%v mapped=%q %v; Java positions=%v whole=%v mapped=%v", name, []rune(tc.Input), positions, found, matched, got, replaceErr, tc.Positions, tc.Whole, tc.Mapped)
			}
		}
	}
	t.Logf("%d Java observations, %d unrepresentable global replacements, %d unrepresentable first replacements, %d mismatches", len(cases), diagnostics, firstDiagnostics, failures)
	if len(cases) != 7714 || diagnostics != 1686 || firstDiagnostics != 192 || failures != 0 {
		t.Fail()
	}
}
