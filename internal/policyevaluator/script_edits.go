package policyevaluator

import (
	"regexp"
	"strings"

	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/requestprocessor"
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
	// Every name in RangerRequestScriptEvaluator.getMacrosMap contains "_".
	if !strings.Contains(source, "_") {
		return ExpandRowFilter(source)
	}
	units := jtext.Units(source)
	edges := requestprocessor.JavaWordBoundaries(units)
	var out strings.Builder
	last := 0
	for i := 1; i < len(edges); i++ {
		start, end := edges[i-1], edges[i]
		if units[start] < 'A' || units[start] > 'Z' {
			continue
		}
		if replacement, ok := scriptcheck.RangerMacro(jtext.FromUnits(units[start:end])); ok {
			out.WriteString(jtext.FromUnits(units[last:start]))
			out.WriteString(replacement)
			last = end
		}
	}
	if last != 0 {
		out.WriteString(jtext.FromUnits(units[last:]))
		source = out.String()
	}
	return ExpandRowFilter(source)
}
