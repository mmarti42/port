package policyevaluator

import (
	"regexp"
	"strings"
	"unicode"
)

// RangerRequestScriptEvaluator.getMacrosMap, Apache Ranger 2.9.0.
var scriptMacros = map[string]string{
	"GET_TAG_NAMES":          "ctx.tagNames",
	"GET_TAG_NAMES_Q":        "ctx.tagNamesQ",
	"GET_TAG_ATTR_NAMES":     "ctx.tagAttrNames",
	"GET_TAG_ATTR_NAMES_Q":   "ctx.tagAttrNamesQ",
	"GET_TAG_ATTR":           "ctx.tagAttr",
	"GET_TAG_ATTR_Q":         "ctx.tagAttrQ",
	"GET_UG_NAMES":           "ctx.ugNames",
	"GET_UG_NAMES_Q":         "ctx.ugNamesQ",
	"GET_UG_ATTR_NAMES":      "ctx.ugAttrNames",
	"GET_UG_ATTR_NAMES_Q":    "ctx.ugAttrNamesQ",
	"GET_UG_ATTR":            "ctx.ugAttr",
	"GET_UG_ATTR_Q":          "ctx.ugAttrQ",
	"GET_UR_NAMES":           "ctx.urNames",
	"GET_UR_NAMES_Q":         "ctx.urNamesQ",
	"GET_USER_ATTR_NAMES":    "ctx.userAttrNames",
	"GET_USER_ATTR_NAMES_Q":  "ctx.userAttrNamesQ",
	"GET_USER_ATTR":          "ctx.userAttr",
	"GET_USER_ATTR_Q":        "ctx.userAttrQ",
	"GET_TAG_ATTR_CSV":       "ctx.tagAttrCsv",
	"GET_TAG_ATTR_Q_CSV":     "ctx.tagAttrCsvQ",
	"GET_UG_ATTR_CSV":        "ctx.ugAttrCsv",
	"GET_UG_ATTR_Q_CSV":      "ctx.ugAttrCsvQ",
	"TAG_ATTR_NAMES_CSV":     "ctx.tagAttrNamesCsv()",
	"TAG_ATTR_NAMES_Q_CSV":   "ctx.tagAttrNamesCsvQ()",
	"TAG_NAMES_CSV":          "ctx.tagNamesCsv()",
	"TAG_NAMES_Q_CSV":        "ctx.tagNamesCsvQ()",
	"UG_ATTR_NAMES_CSV":      "ctx.ugAttrNamesCsv()",
	"UG_ATTR_NAMES_Q_CSV":    "ctx.ugAttrNamesCsvQ()",
	"UG_NAMES_CSV":           "ctx.ugNamesCsv()",
	"UG_NAMES_Q_CSV":         "ctx.ugNamesCsvQ()",
	"UR_NAMES_CSV":           "ctx.urNamesCsv()",
	"UR_NAMES_Q_CSV":         "ctx.urNamesCsvQ()",
	"USER_ATTR_NAMES_CSV":    "ctx.userAttrNamesCsv()",
	"USER_ATTR_NAMES_Q_CSV":  "ctx.userAttrNamesCsvQ()",
	"HAS_TAG":                "ctx.hasTag",
	"HAS_ANY_TAG":            "ctx.hasAnyTag()",
	"HAS_NO_TAG":             "!ctx.hasAnyTag()",
	"HAS_USER_ATTR":          "ctx.hasUserAttr",
	"HAS_UG_ATTR":            "ctx.hasUgAttr",
	"HAS_TAG_ATTR":           "ctx.hasTagAttr",
	"IS_IN_GROUP":            "ctx.isInGroup",
	"IS_IN_ROLE":             "ctx.isInRole",
	"IS_IN_ANY_GROUP":        "ctx.isInAnyGroup()",
	"IS_IN_ANY_ROLE":         "ctx.isInAnyRole()",
	"IS_NOT_IN_ANY_GROUP":    "!ctx.isInAnyGroup()",
	"IS_NOT_IN_ANY_ROLE":     "!ctx.isInAnyRole()",
	"IS_ACCESS_TIME_AFTER":   "ctx.isAccessTimeAfter",
	"IS_ACCESS_TIME_BEFORE":  "ctx.isAccessTimeBefore",
	"IS_ACCESS_TIME_BETWEEN": "ctx.isAccessTimeBetween",
}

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
		if replacement, ok := scriptMacros[word]; ok {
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
