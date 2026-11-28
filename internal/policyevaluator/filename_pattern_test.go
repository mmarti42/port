package policyevaluator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/jtext"
)

func TestFilenamePatternsAgainstCommonsIO(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/resource-paths/filename-patterns.json")
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		PatternAlphabet, ValueAlphabet, SHA256 string
		MaxLength                              int
		ExtraPatterns, ExtraValues             jtext.Names
	}
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}
	words := func(alphabet string, extra []string) []string {
		all := []string{""}
		first := 0
		for range suite.MaxLength {
			end := len(all)
			for _, prefix := range all[first:end] {
				for _, letter := range alphabet {
					all = append(all, prefix+string(letter))
				}
			}
			first = end
		}
		return append(all, extra...)
	}
	patterns := words(suite.PatternAlphabet, suite.ExtraPatterns)
	values := words(suite.ValueAlphabet, suite.ExtraValues)
	results := make([]byte, 0, len(patterns)*2*len(values))
	for _, pattern := range patterns {
		tokens := filenameTokens(pattern)
		for _, ignoreCase := range []bool{false, true} {
			for _, text := range values {
				var decision byte
				if matchesFilename(tokens, text, ignoreCase) {
					decision = 1
				}
				results = append(results, decision)
			}
		}
	}
	sum := sha256.Sum256(results)
	if got := hex.EncodeToString(sum[:]); got != suite.SHA256 {
		t.Fatalf("%d comparisons: got %s, Commons IO %s", len(results), got, suite.SHA256)
	}
}
