package requestprocessor

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"github.com/mmarti42/port/internal/jtext"
	"os"
	"slices"
	"testing"
)

// Expected values are UTF-16 code units emitted by the actual Ranger RegEx,
// including unpaired surrogates left by a replacement inside a pair.
func TestGeneratedJavaPatternCorpus(t *testing.T) {
	data, err := os.ReadFile("../../testdata/apache/requestprocessor/patterns_generated.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Counts map[string]int
		Cases  []struct {
			Pattern, Replacement, Input string
			CompatibilityBoundary       string
			ExpectedUTF16               []uint16
		}
	}
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err = json.NewDecoder(reader).Decode(&fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != 315056 || fixture.Counts["matched"] != 315056 || fixture.Counts["unsupported"] != 0 {
		t.Fatal("generated corpus coverage changed; regenerate and review explicit compatibility counts")
	}
	cache := make(map[[2]string]*mapper)
	compileErrors := make(map[[2]string]error)
	mismatchPatterns := make(map[string]int)
	passed, unsupported, failed := 0, 0, 0
	for _, tc := range fixture.Cases {
		key := [2]string{tc.Pattern, tc.Replacement}
		m := cache[key]
		compileErr := compileErrors[key]
		if m == nil && compileErr == nil {
			m, err = newMapper(UsernameHandler, UsernameRegex, map[string]*string{UsernameHandler: str(RegexHandlerClass), RegexSeparator: str("~"), UsernameRegex: str("s~" + tc.Pattern + "~" + tc.Replacement + "~")})
			compileErr = err
			compileErrors[key] = err
			cache[key] = m
		}
		if compileErr != nil {
			if !errors.Is(compileErr, ErrUnsupportedRegex) || tc.CompatibilityBoundary != "pattern" {
				t.Fatalf("unexpected compile error %q: %v", tc.Pattern, compileErr)
			}
			unsupported++
			continue
		}
		got, err := m.transform(tc.Input)
		if errors.Is(err, ErrUnsupportedRegex) {
			if tc.CompatibilityBoundary == "" {
				t.Fatalf("new unsupported case: %q %q %v", tc.Pattern, tc.Input, err)
			}
			unsupported++
			continue
		}
		if tc.CompatibilityBoundary != "" {
			t.Fatalf("compatibility boundary silently accepted %q %q: %s", tc.Pattern, tc.Input, tc.CompatibilityBoundary)
		}
		if err != nil || !slices.Equal(jtext.Units(got), tc.ExpectedUTF16) {
			failed++
			mismatchPatterns[tc.Pattern]++
			if failed <= 30 {
				t.Errorf("pattern=%q replacement=%q input=%q: got %q (%v), err %v; Java UTF16 %v", tc.Pattern, tc.Replacement, tc.Input, got, jtext.Units(got), err, tc.ExpectedUTF16)
			}
		} else {
			passed++
		}
	}
	t.Logf("actual Ranger RegEx: matched %d, explicit compatibility errors %d, mismatches %d", passed, unsupported, failed)
	if passed != fixture.Counts["matched"] || unsupported != fixture.Counts["unsupported"] {
		t.Errorf("coverage counts differ from generated contract: matched %d/%d unsupported %d/%d", passed, fixture.Counts["matched"], unsupported, fixture.Counts["unsupported"])
	}
	if failed > 0 {
		t.Logf("mismatched patterns: %#v", mismatchPatterns)
		t.Fatalf("%d Java Pattern mismatches", failed)
	}
}

func TestUnicodeDataProvenance(t *testing.T) {
	if got := unicode17().JavaVersion; got != "17.0.21+9" {
		t.Fatalf("unexpected oracle Unicode version %q", got)
	}
	if len(unicode17().Sets) != 661 || len(unicode17().Aliases) != 865 {
		t.Fatal("incomplete generated Java property data")
	}
}

// In acceptance mode a recorded diagnostic still differs from a JDK result.
// The one-based fixture row lets a reviewer reproduce an individual case.
func reportPatternDifference(t *testing.T, suite string, row int, pattern, input string, mapped []uint16, err error) {
	t.Helper()
	if os.Getenv("GP6_STRICT_ACCEPTANCE") == "1" {
		t.Errorf("STRICT_MISMATCH %s/%d pattern=%q input=%q RangerUTF16=%04x Go=%v", suite, row+1, pattern, input, mapped, err)
	}
}
