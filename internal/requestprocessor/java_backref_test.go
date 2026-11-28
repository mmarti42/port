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

func TestJavaCaseInsensitiveBackrefs(t *testing.T) {
	file, err := os.Open("../../testdata/apache/requestprocessor/backreferences.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var cases []struct {
		Pattern, Input, Replacement                        string
		Positions                                          []int
		MappedUTF16                                        []uint16
		Whole, WholeBounds, FindBounds, EmptySupplementary bool
	}
	if err = json.NewDecoder(reader).Decode(&cases); err != nil {
		t.Fatal(err)
	}
	type plan struct {
		find, whole *JavaPattern
		chain       *mapper
	}
	compiled := map[string]plan{}
	var mismatches, findExceptions, wholeExceptions, empty int
	for _, tc := range cases {
		p, ok := compiled[tc.Pattern]
		if !ok {
			p.find, err = CompileJavaPattern(tc.Pattern, false)
			if err != nil {
				t.Fatalf("%q: %v", tc.Pattern, err)
			}
			p.whole, err = CompileJavaPattern(tc.Pattern, true)
			if err != nil {
				t.Fatal(err)
			}
			p.chain, err = newMapper(UsernameHandler, UsernameRegex, map[string]*string{
				UsernameHandler: str(RegexHandlerClass), RegexSeparator: str("~"),
				UsernameRegex: str("s~^agent-~~"), UsernameRegex + ".1": str("s~" + tc.Pattern + "~" + tc.Replacement + "~"),
				UsernameRegex + ".2": str("s~!~Z~"),
			})
			if err != nil {
				t.Fatal(err)
			}
			compiled[tc.Pattern] = p
		}
		isWhole, wholeErr := p.whole.Matches(tc.Input)
		mapped, mapErr := p.chain.transform("agent-" + tc.Input)
		if tc.EmptySupplementary {
			empty++
		}
		if tc.FindBounds {
			findExceptions++
		}
		if tc.WholeBounds {
			wholeExceptions++
		}
		mappingOK := mapErr == nil && slices.Equal(utf16.Encode([]rune(mapped)), tc.MappedUTF16)
		if tc.EmptySupplementary {
			mappingOK = errors.Is(mapErr, ErrUnsupportedRegex)
		}
		offsets := []int{0}
		for _, r := range tc.Input {
			offsets = append(offsets, offsets[len(offsets)-1]+utf16.RuneLen(r))
		}
		var positions []int
		m, findErr := p.find.rule.regex.FindStringMatch(tc.Input)
		for m != nil && findErr == nil {
			positions = append(positions, offsets[m.Index], offsets[m.Index+m.Length])
			m, findErr = p.find.rule.regex.FindNextMatch(m)
		}
		expectBounds := func(got error, want bool) bool {
			return got == nil && !want || want && errors.Is(got, errJavaRefBounds)
		}
		findOK := expectBounds(findErr, tc.FindBounds) && slices.Equal(positions, tc.Positions)
		if tc.EmptySupplementary {
			// Java resumes past an empty match by a UTF-16 unit. Up to the
			// first empty result the two scanners must still agree exactly.
			for i := 0; i < len(tc.Positions); i += 2 {
				if tc.Positions[i] == tc.Positions[i+1] {
					findOK = len(positions) >= i+2 && slices.Equal(positions[:i+2], tc.Positions[:i+2])
					break
				}
			}
		}
		if !mappingOK || !findOK || isWhole != tc.Whole || !expectBounds(wholeErr, tc.WholeBounds) {
			mismatches++
			if mismatches <= 12 {
				t.Errorf("%s %U: Go %q err=%v find=%v(%v) whole=%v(%v); Java mapped UTF16=%v find=%v exception=%v whole=%v exception=%v", tc.Pattern, []rune(tc.Input), mapped, mapErr, positions, findErr, isWhole, wholeErr, tc.MappedUTF16, tc.Positions, tc.FindBounds, tc.Whole, tc.WholeBounds)
			}
		}
	}
	t.Logf("%d cases, %d Java find exceptions, %d Java whole-match exceptions, %d supplementary empty-match diagnostics, %d mismatches", len(cases), findExceptions, wholeExceptions, empty, mismatches)
	if mismatches > 0 || len(cases) != 20516 || findExceptions != 221 || wholeExceptions != 78 || empty != 260 {
		t.Fatal("unexpected backreference corpus result")
	}
}
