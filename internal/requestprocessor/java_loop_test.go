package requestprocessor

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/requestprocessor/regexp2"
)

func TestGraphemeLoopCorpus(t *testing.T) {
	checkCompoundUTF16(t, "grapheme_loops.json", 480, 359, 491, 123)
}

func TestGraphemeEmptyLoopCorpus(t *testing.T) {
	checkCompoundUTF16(t, "grapheme_empty_loops.json", 429, 359, 491, 180)
}

func TestDeterministicEmptyGraphemeCorpus(t *testing.T) {
	checkCompoundUTF16(t, "grapheme_deterministic_empty.json", 21, 2, 11, 3)
}

func TestGraphemeLoopCaptureCorpus(t *testing.T) {
	checkCompoundUTF16(t, "grapheme_loop_captures.json", 36, 2, 36, 3)
}

func TestGraphemeSpecialAtomCorpus(t *testing.T) {
	checkCompoundUTF16(t, "grapheme_special_atoms.json", 134, 2, 38, 8)
}

func TestGraphemeLoopSearchStarts(t *testing.T) {
	checkLoopSearchStarts(t, "grapheme_loop_state.tsv", 949)
}

func TestGraphemeEmptyLoopSearchStarts(t *testing.T) {
	checkLoopSearchStarts(t, "grapheme_empty_loop_state.tsv", 919)
}

func checkLoopSearchStarts(t *testing.T, file string, expected int) {
	t.Helper()
	f, err := os.Open("../../testdata/apache/requestprocessor/" + file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	if !scanner.Scan() || scanner.Text() != "pattern\tinputUTF16\toperation\tpriorLast\tmatch\tlast\tfailedPositions" {
		t.Fatal("missing JDK trace header")
	}
	var source string
	var rule replacementRule
	var match *regexp2.Match
	count := 0
	for scanner.Scan() {
		row := strings.Split(scanner.Text(), "\t")
		if len(row) != 7 {
			t.Fatal(scanner.Text())
		}
		if source != row[0] {
			source = row[0]
			rule, err = compileRuleWithUnitInput(source, false, true)
			if err != nil {
				t.Fatal(source, err)
			}
		}
		_, units := lookbehindUnits(fromHexUnits(t, row[1]))
		switch {
		case strings.HasPrefix(row[2], "find("):
			start, e := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(row[2], "find("), ")"))
			if e != nil {
				t.Fatal(e)
			}
			match, err = rule.utf16Regex.FindRunesMatchStartingAt(units, start)
		case row[2] == "next(0)":
			match, err = rule.utf16Regex.FindRunesMatch(units)
		case strings.HasPrefix(row[2], "next("):
			match, err = rule.utf16Regex.FindNextMatch(match)
		default:
			t.Fatalf("unknown Matcher operation %q", row[2])
		}
		got := "none"
		if IsJavaMatchBoundsError(err) {
			got = "bounds"
		} else if err != nil {
			t.Fatal(err)
		} else if match != nil {
			got = fmt.Sprintf("%d:%d", match.Index, match.Index+match.Length)
		}
		if got != row[4] {
			t.Errorf("%s %s %s: Java %s (last=%s loops=%s), Go %s", source, row[1], row[2], row[4], row[5], row[6], got)
		}
		count++
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if count != expected {
		t.Fatalf("expected %d JDK search observations, got %d", expected, count)
	}
}
