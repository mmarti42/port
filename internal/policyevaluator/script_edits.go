package policyevaluator

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/mmarti42/port/internal/scriptcheck"
)

var doubleBracket = regexp.MustCompile(`\[\[([}{$"a-zA-Z0-9_.\[\]]+)(?:,['"]([^\r\n]+?)['"])*\]\]`)

// ExpandRowFilter reproduces JavaScriptEdits.replaceDoubleBrackets, which the
// row-filter evaluator runs on the SQL template before it locates request expressions.
func ExpandRowFilter(text string) string {
	return doubleBracket.ReplaceAllStringFunc(text, func(s string) string {
		m := doubleBracket.FindStringSubmatch(s)
		sep := m[2]
		if sep == "" {
			sep = ","
		}
		return m[1] + ".split(\"" + sep + "\")"
	})
}

// PrepareScript applies Ranger's raw-source macro and bracket rewrites before
// parsing. MacroProcessor uses word boundaries even within string literals.
func PrepareScript(source string) string {
	var out strings.Builder
	start := -1
	writeWord := func(end int) {
		word := source[start:end]
		if replacement, ok := scriptcheck.RangerMacro(word); ok {
			out.WriteString(replacement)
		} else {
			out.WriteString(word)
		}
		start = -1
	}
	for i, r := range source {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			writeWord(i)
		}
		out.WriteRune(r)
	}
	if start >= 0 {
		writeWord(len(source))
	}
	return ExpandRowFilter(out.String())
}
