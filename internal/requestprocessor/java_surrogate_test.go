package requestprocessor

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestJavaSurrogateAtomsAndChains(t *testing.T) {
	f, err := os.Open("../../testdata/apache/requestprocessor/surrogates.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var fixture struct {
		Find []struct {
			Pattern, Input, Replacement string
			Hits                        [][]int
			Whole                       bool
			Output                      []uint16
		}
		Chains []struct {
			Rules  []string
			Input  string
			Output []uint16
		}
	}
	if err = json.NewDecoder(z).Decode(&fixture); err != nil {
		t.Fatal(err)
	}
	matchedOutput := func(value string, e error, expected []uint16) bool {
		_, orphan := checkedUTF16(expected)
		if orphan != nil {
			var actual *unpairedResult
			return errors.As(e, &actual) && slices.Equal(actual.units, expected)
		}
		return e == nil && slices.Equal(expected, utf16.Encode([]rune(value)))
	}
	var current string
	var find, whole *JavaPattern
	bad := map[string]int{}
	exact, orphans := 0, 0
	for _, r := range fixture.Find {
		if r.Pattern != current {
			current = r.Pattern
			find, err = CompileJavaPattern(current, false)
			if err != nil {
				t.Fatal(current, err)
			}
			whole, err = CompileJavaPattern(current, true)
			if err != nil {
				t.Fatal(current, err)
			}
		}
		value, e := find.Replace(r.Input, r.Replacement, true)
		ok := matchedOutput(value, e, r.Output)
		yes, e := whole.Matches(r.Input)
		ok = ok && e == nil && yes == r.Whole
		in := []rune(r.Input)
		offsets := []int{0}
		for _, c := range in {
			offsets = append(offsets, offsets[len(offsets)-1]+utf16.RuneLen(c))
		}
		re := find.rule.regex
		if strings.IndexFunc(r.Input, func(cp rune) bool { return cp > 0xffff }) >= 0 && find.rule.needsUTF16Input && find.rule.utf16Regex != nil {
			_, in = lookbehindUnits(r.Input)
			re = find.rule.utf16Regex
			offsets = make([]int, len(in)+1)
			for i := range offsets {
				offsets[i] = i
			}
		}
		hits := [][]int{}
		m, e := re.FindRunesMatch(in)
		for m != nil && e == nil {
			var row []int
			for i := 0; i <= find.rule.groups; i++ {
				g := m.GroupByNumber(i)
				if g == nil || len(g.Captures) == 0 {
					row = append(row, -1, -1)
				} else {
					row = append(row, offsets[g.Index], offsets[g.Index+g.Length])
				}
			}
			hits = append(hits, row)
			m, e = re.FindNextMatch(m)
		}
		ok = ok && e == nil && reflect.DeepEqual(hits, r.Hits)
		if !ok {
			bad[current]++
			if bad[current] == 1 {
				t.Errorf("pattern %s %q: got %q (%v) whole=%v, offsets %v, expected %x whole=%v offsets %v", current, r.Input, value, e, yes, hits, r.Output, r.Whole, r.Hits)
			}
		} else if _, e := checkedUTF16(r.Output); e != nil {
			orphans++
		} else {
			exact++
		}
	}
	var chain *mapper
	var prev []string
	chainExact, chainOrphans := 0, 0
	for _, r := range fixture.Chains {
		if !slices.Equal(prev, r.Rules) {
			config := map[string]*string{UsernameHandler: str(RegexHandlerClass), RegexSeparator: str("~")}
			for i, s := range r.Rules {
				k := UsernameRegex
				if i > 0 {
					k += "." + strconv.Itoa(i)
				}
				config[k] = str(s)
			}
			chain, err = newMapper(UsernameHandler, UsernameRegex, config)
			if err != nil {
				t.Fatal(r.Rules, err)
			}
			prev = r.Rules
		}
		got, e := chain.transform(r.Input)
		if !matchedOutput(got, e, r.Output) {
			key := strings.Join(prev, " ")
			bad[key]++
			if bad[key] == 1 {
				t.Errorf("chain %v %q: %q (%v) wanted %x", prev, r.Input, got, e, r.Output)
			}
		} else if _, e := checkedUTF16(r.Output); e != nil {
			chainOrphans++
		} else {
			chainExact++
		}
	}
	t.Logf("patterns %d exact + %d unpaired; chains %d exact + %d unpaired; differences %v", exact, orphans, chainExact, chainOrphans, bad)
	if exact != 7448 || orphans != 872 || chainExact != 2908 || chainOrphans != 212 {
		t.Fatal("surrogate corpus coverage changed; review Java values and boundary counts")
	}
}
