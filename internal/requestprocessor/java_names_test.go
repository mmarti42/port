package requestprocessor

import (
	"errors"
	"fmt"
	"testing"
)

// The generator checks Character.codePointOf(Character.getName(cp)) for all
// named JDK code points, including unpaired UTF-16 code units. Replay every
// explicit name and every reconstructed range through the native lookup.
func TestAllJDK17Names(t *testing.T) {
	names := javaNames()
	if names.JavaVersion != "17.0.21+9" || len(names.Names) != 33762 || len(names.ByBlock) != 18 || len(names.UpperASCII) != 10 {
		t.Fatalf("unexpected JDK character name table: %s", names.JavaVersion)
	}
	check := func(name string, want rune) {
		t.Helper()
		if cp, ok := javaCodePointOf(name); !ok || cp != want {
			t.Fatalf("%q: got %U, want %U", name, cp, want)
		}
	}
	count := len(names.Names)
	for name, cp := range names.Names {
		check(name, cp)
	}
	for block, ranges := range names.ByBlock {
		for i := 0; i < len(ranges); i += 2 {
			for cp := ranges[i]; cp <= ranges[i+1]; cp++ {
				check(fmt.Sprintf("%s %X", block, cp), cp)
				count++
			}
		}
	}
	if count != 283440 || count != names.Count {
		t.Fatalf("decoded %d names (table declares %d)", count, names.Count)
	}
}

func TestNamedPatternErrors(t *testing.T) {
	for _, source := range []string{"\\N{}", "\\N{NO SUCH CHARACTER}", "[\\N{PRIVATE USE AREA E0000}]", "\\N{PRIVATE USE AREA E001", "\\N"} {
		if _, err := CompileJavaPattern(source, false); err == nil || errors.Is(err, ErrUnsupportedRegex) {
			t.Errorf("%q: expected invalid Java pattern, got %v", source, err)
		}
	}
	for _, source := range []string{"\\N{HIGH SURROGATES D83D}", "[\\N{LOW SURROGATES DE00}]"} {
		p, err := CompileJavaPattern(source, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := p.Find("😀"); ok || err != nil {
			t.Errorf("%q matched part of a scalar: %v, %v", source, ok, err)
		}
	}
	// Java strings can contain a lone surrogate. The scalar emoji does
	// not match that single UTF-16 unit. Other malformed bytes are invalid.
	pattern, err := CompileJavaPattern("\\N{GRINNING FACE}", false)
	if err != nil {
		t.Fatal(err)
	}
	if matched, err := pattern.Matches("\xed\xa0\xbd"); err != nil || matched {
		t.Errorf("named scalar on unpaired surrogate: %v, %v", matched, err)
	}
	if _, err = pattern.Matches("\xff"); !errors.Is(err, ErrUnsupportedRegex) {
		t.Errorf("invalid UTF-8 input: got %v", err)
	}
}
