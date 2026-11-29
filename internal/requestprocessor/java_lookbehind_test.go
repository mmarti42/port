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

	upstream "github.com/dlclark/regexp2"
	"github.com/mmarti42/port/internal/requestprocessor/regexp2"
)

func TestJavaLookbehind(t *testing.T) {
	f, err := os.Open("../../testdata/apache/requestprocessor/lookbehind_cases.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var rows []struct {
		Pattern, Input, Replacement string
		Valid, Whole                bool
		Captures                    [][]int
		Mapped                      []uint16
	}
	if err = json.NewDecoder(z).Decode(&rows); err != nil {
		t.Fatal(err)
	}
	var name string
	var find, whole *JavaPattern
	var chain *mapper
	var compileErr error
	bad := map[string]int{}
	invalid, bounds, exact := 0, 0, 0
	for _, row := range rows {
		if name != row.Pattern {
			name = row.Pattern
			find, compileErr = CompileJavaPattern(name, false)
			if compileErr == nil {
				whole, err = CompileJavaPattern(name, true)
				if err != nil {
					t.Fatal(err)
				}
			}
			chain, err = newMapper(UsernameHandler, UsernameRegex, map[string]*string{UsernameHandler: str(RegexHandlerClass), RegexSeparator: str("~"), UsernameRegex: str("s~^gp:~~"), UsernameRegex + ".1": str("s~" + name + "~" + row.Replacement + "~"), UsernameRegex + ".2": str("s~!~Z~")})
			if err != nil && !errors.Is(err, ErrUnsupportedRegex) {
				t.Errorf("%s initialization: %v", name, err)
				continue
			}
		}
		if !row.Valid {
			invalid++
		}
		if (compileErr == nil) != row.Valid || errors.Is(compileErr, ErrUnsupportedRegex) || chain == nil {
			bad[name]++
			if bad[name] == 1 {
				t.Errorf("%s: valid=%v, error=%v", name, row.Valid, compileErr)
			}
			continue
		}
		mapped, mapErr := chain.transform("gp:" + row.Input)
		hasPair := strings.IndexFunc(row.Input, func(cp rune) bool { return cp > 0xffff }) >= 0
		unpaired := jtext.HasUnpaired(jtext.FromUnits(row.Mapped))
		ok := mapErr == nil && slices.Equal(jtext.Units(mapped), row.Mapped)
		if unpaired {
			bounds++
		}

		var captures [][]int
		if row.Valid {
			matched, e := whole.Matches(row.Input)
			ok = ok && e == nil && matched == row.Whole
			offsets := []int{0}
			for _, cp := range row.Input {
				offsets = append(offsets, offsets[len(offsets)-1]+utf16.RuneLen(cp))
			}
			engine := find.rule.regex
			input := []rune(row.Input)
			if hasPair && find.rule.utf16Regex != nil {
				engine = find.rule.utf16Regex
				_, input = lookbehindUnits(row.Input)
				offsets = make([]int, len(input)+1)
				for i := range offsets {
					offsets[i] = i
				}
			}
			m, e := engine.FindRunesMatch(input)
			for m != nil && e == nil {
				var observed []int
				for i := 0; i <= find.rule.groups; i++ {
					g := m.GroupByNumber(i)
					if g == nil || len(g.Captures) == 0 {
						observed = append(observed, -1, -1)
					} else {
						observed = append(observed, offsets[g.Index], offsets[g.Index+g.Length])
					}
				}
				captures = append(captures, observed)
				m, e = engine.FindNextMatch(m)
			}
			ok = ok && e == nil && len(captures) == len(row.Captures)
			for i, c := range captures {
				ok = ok && i < len(row.Captures) && slices.Equal(c, row.Captures[i])
			}
		}
		if !ok {
			bad[name]++
			if bad[name] <= 1 {
				t.Errorf("%s %q: Go %q (%v) groups %v, Java %q groups %v", name, row.Input, mapped, mapErr, captures, string(utf16.Decode(row.Mapped)), row.Captures)
			}
		} else if !unpaired {
			exact++
		}
	}
	t.Logf("%d JDK observations (%d invalid-pattern cases), %d exact, %d exact unpaired results, differences %v", len(rows), invalid, exact, bounds, bad)
	if len(rows) != 24624 || invalid != 6080 || exact != 24552 || bounds != 72 {
		t.Fatal("lookbehind corpus coverage changed; review supported cases and diagnostics")
	}
}

func TestLookbehindRunnerOptIn(t *testing.T) {
	// An ordinary empty group reference matches at any input position.
	pattern := `(?<E>)(?<=(?=(?<1>a+)\k<E>)[\s\S]{1,}?)b`
	stock, err := upstream.Compile(pattern, upstream.None)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := stock.FindStringMatch("aaabaa")
	if err != nil || expected == nil {
		t.Fatal(expected, err)
	}
	re, err := regexp2.Compile(pattern, regexp2.None)
	if err != nil {
		t.Fatal(err)
	}
	before, err := re.FindStringMatch("aaabaa")
	if err != nil || before == nil || before.Index != expected.Index || before.GroupByNumber(1).String() != expected.GroupByNumber(1).String() {
		t.Fatal(before, expected, err)
	}
	// Configure a fresh engine before use. The registered reference tests
	// the exact current position; discarded alternatives can retain group 1.
	pattern = `(?:(?<E>)(?<=(?=(?<1>a+)\k<E>)[\s\S]{1,}?)x|b)\1`
	re, err = regexp2.Compile(pattern, regexp2.None)
	if err != nil {
		t.Fatal(err)
	}
	re.SetLookbehindEnds(map[string][]string{"E": {"1"}})
	hit, err := re.FindStringMatch("aba")
	if err != nil || hit == nil || hit.String() != "ba" || hit.GroupByNumber(1).Index != 0 {
		t.Fatal(hit, err)
	}
	hit, err = re.FindStringMatch("b")
	if err != nil || hit != nil {
		t.Fatal("captures leaked across searches", hit, err)
	}
}

func TestWrappedLookbehindCompilationBounds(t *testing.T) {
	for i, source := range []string{"(?<=😀+a?b?)c", "(?<=a{2147483646}bbb)c", "(?<=(😀+)ab)c"} {
		if _, err := CompileJavaPattern(source, false); !errors.Is(err, ErrUnsupportedRegex) {
			t.Errorf("%s should report the unproven overflow, got %v", source, err)
		} else if os.Getenv("GP6_STRICT_ACCEPTANCE") == "1" {
			t.Errorf("STRICT_MISMATCH lookbehind_overflow_compile/%d pattern=%q Ranger=valid Go=%v", i+1, source, err)
		}
	}
	for _, source := range []string{"(?<=(a{2147483646}bb))c", "(?<=😀+ab)c"} {
		re, err := compileRuleWithUnitInput(source, false, true)
		if err != nil {
			t.Fatal(err)
		}
		// Both emitted programs have size bounded by the literal spelling.
		// Empty-window capture slots stay present without their original body.
		for _, program := range []string{re.regex.String(), re.utf16Regex.String()} {
			if strings.Contains(program, "2147483646") || strings.ContainsAny(program, "+*") {
				t.Errorf("%s emitted the original repetition: %s", source, program)
			}
		}
	}
}

func TestLookbehindUTF16SearchAndSubstitution(t *testing.T) {
	p, err := CompileJavaPattern("(?<=(.))x", false)
	if err != nil {
		t.Fatal(err)
	}
	text, ok, err := p.Find("😀x")
	if err != nil || !ok || text != "x" {
		t.Fatal(text, ok, err)
	}
	text, err = p.Replace("😀x", "<$0>", true)
	if err != nil || text != "😀<x>" {
		t.Fatal(text, err)
	}
	if text, err = p.Replace("😀x", "<$1>", true); err != nil || !slices.Equal(jtext.Units(text), []uint16{0xd83d, 0xde00, 60, 0xde00, 62}) {
		t.Fatal(err)
	}
	p, err = CompileJavaPattern(`(?<=(.))x\1`, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, matched, err := p.Find("😀x"); err != nil || matched {
		t.Fatal("backreference has no remaining input", matched, err)
	}
}

func TestLookbehindPreservesScalarAtAnchor(t *testing.T) {
	p, err := CompileJavaPattern("(?<=^(.a?))x", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ input, want string }{{"😀x", "😀reader"}, {"😀ax", "😀ax"}, {"a😀x", "a😀x"}} {
		got, err := p.Replace(tc.input, "reader", true)
		if err != nil || got != tc.want {
			t.Errorf("%q: got %q (%v), want %q", tc.input, got, err, tc.want)
		}
	}
}
