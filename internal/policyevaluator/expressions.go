package policyevaluator

import "regexp"

// Java Pattern's dot excludes line terminators, including CR and Unicode separators.
var expressionPattern = regexp.MustCompile("\\$\\{\\{([^\\r\\n\\x{85}\\x{2028}\\x{2029}]*?)\\}\\}")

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
