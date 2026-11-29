package requestprocessor

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// Data produced by oracle/requestprocessor/UnicodeDataGenerator.java using
// the same pinned Temurin17 oracle as the actual Ranger 2.9.0 RegEx tests.
//
//go:embed unicode17.json.gz
var javaUnicodeData []byte

type runeSpan struct{ lo, hi rune }
type runeSet []runeSpan
type unicodeTables struct {
	JavaVersion  string
	Sets         map[string][]rune
	Aliases      map[string]string
	Folds        [][]rune
	CaseMappings [][3]rune
	fold         map[rune][]rune
	mappings     map[rune][2]rune
}

var unicode17 = sync.OnceValue(func() *unicodeTables {
	reader, err := gzip.NewReader(bytes.NewReader(javaUnicodeData))
	if err != nil {
		panic(err)
	}
	defer reader.Close()
	var tables unicodeTables
	if err = json.NewDecoder(reader).Decode(&tables); err != nil {
		panic(err)
	}
	tables.fold = make(map[rune][]rune)
	tables.mappings = make(map[rune][2]rune)
	for _, group := range tables.Folds {
		for _, cp := range group {
			tables.fold[cp] = group
		}
	}
	for _, mapping := range tables.CaseMappings {
		tables.mappings[mapping[0]] = [2]rune{mapping[1], mapping[2]}
	}
	return &tables
})

func tableSet(key string) (runeSet, bool) {
	tables := unicode17()
	raw, ok := tables.Sets[key]
	if !ok {
		return nil, false
	}
	result := make(runeSet, 0, len(raw)/2)
	for index := 0; index < len(raw); index += 2 {
		result = append(result, runeSpan{raw[index], raw[index+1]})
	}
	return result, true
}
func mustSet(key string) runeSet {
	result, ok := tableSet(key)
	if !ok {
		panic("unknown internal Java property " + key)
	}
	return result
}
func span(lo, hi rune) runeSet { return runeSet{{lo, hi}} }
func (s runeSet) contains(cp rune) bool {
	index, _ := slices.BinarySearchFunc(s, cp, func(a runeSpan, b rune) int {
		if a.hi < b {
			return -1
		}
		if a.lo > b {
			return 1
		}
		return 0
	})
	return index < len(s) && s[index].lo <= cp && s[index].hi >= cp
}
func union(sets ...runeSet) runeSet {
	var result runeSet
	for _, set := range sets {
		result = append(result, set...)
	}
	slices.SortFunc(result, func(a, b runeSpan) int {
		if a.lo < b.lo {
			return -1
		}
		if a.lo > b.lo {
			return 1
		}
		return 0
	})
	var out runeSet
	for _, part := range result {
		n := len(out)
		if n != 0 && part.lo <= out[n-1].hi+1 {
			if part.hi > out[n-1].hi {
				out[n-1].hi = part.hi
			}
		} else {
			out = append(out, part)
		}
	}
	return out
}
func intersect(a, b runeSet) runeSet {
	var out runeSet
	for i, j := 0, 0; i < len(a) && j < len(b); {
		lo, hi := max(a[i].lo, b[j].lo), min(a[i].hi, b[j].hi)
		if lo <= hi {
			out = append(out, runeSpan{lo, hi})
		}
		if a[i].hi < b[j].hi {
			i++
		} else {
			j++
		}
	}
	return out
}
func complement(s runeSet) runeSet {
	var out runeSet
	next := rune(0)
	for _, part := range s {
		if next < part.lo {
			out = append(out, runeSpan{next, part.lo - 1})
		}
		next = part.hi + 1
	}
	if next <= 0x10ffff {
		out = append(out, runeSpan{next, 0x10ffff})
	}
	return out
}
func (s runeSet) regex() string {
	if len(s) == 0 {
		return `(?!)`
	}
	var out strings.Builder
	out.WriteByte('[')
	for _, part := range s {
		out.WriteString(escapeRune(part.lo))
		if part.lo != part.hi {
			out.WriteByte('-')
			out.WriteString(escapeRune(part.hi))
		}
	}
	out.WriteByte(']')
	return out.String()
}
func escapeRune(cp rune) string {
	if cp <= 0xffff {
		return fmt.Sprintf(`\u%04x`, cp)
	}
	return string(cp)
}

// Pattern.single uses a general CharPredicate for SingleS and SingleU.
// A one-character node can therefore select StartS even when cp is ASCII.
func javaGeneralSingle(cp rune, flags javaFlags) bool {
	if requiresSupplementaryNode(cp) {
		return true
	}
	if flags.insensitive && flags.unicodeCase {
		mapped, ok := unicode17().mappings[cp]
		return ok && mapped[0] != mapped[1]
	}
	return false
}

func foldLiteral(cp rune, flags javaFlags, slice bool) runeSet {
	if !flags.insensitive {
		return span(cp, cp)
	}
	if !flags.unicodeCase {
		if cp >= 'a' && cp <= 'z' {
			return union(span(cp, cp), span(cp-32, cp-32))
		}
		if cp >= 'A' && cp <= 'Z' {
			return union(span(cp, cp), span(cp+32, cp+32))
		}
		return span(cp, cp)
	}
	tables := unicode17()
	mapped, ok := tables.mappings[cp]
	if !slice && (!ok || mapped[0] == mapped[1]) {
		return span(cp, cp)
	}
	if len(tables.fold[cp]) == 0 {
		return span(cp, cp)
	}
	var result runeSet
	for _, member := range tables.fold[cp] {
		result = append(result, runeSpan{member, member})
	}
	return union(result)
}
func foldRange(lo, hi rune, flags javaFlags) runeSet {
	result := span(lo, hi)
	if !flags.insensitive {
		return result
	}
	if !flags.unicodeCase {
		for cp := rune(0); cp < 128; cp++ {
			lower, upper := cp, cp
			if cp >= 'A' && cp <= 'Z' {
				lower = cp + 32
			}
			if cp >= 'a' && cp <= 'z' {
				upper = cp - 32
			}
			if result.contains(lower) || result.contains(upper) {
				result = union(result, span(cp, cp))
			}
		}
		return result
	}
	original := result
	for _, mapping := range unicode17().CaseMappings {
		if original.contains(mapping[1]) || original.contains(mapping[2]) {
			result = append(result, runeSpan{mapping[0], mapping[0]})
		}
	}
	return union(result)
}

// bmp reports the JDK predicate's node type. Even a Unicode block whose
// entire range fits in the BMP selects StartS, which skips a surrogate pair
// after a failed candidate.
func propertySet(name string, flags javaFlags) (set runeSet, bmp bool, err error) {
	tables := unicode17()
	kind := "p"
	if flags.insensitive {
		kind = "pi"
	}
	lookup := func(prefix, value string) (runeSet, bool, error) {
		if set, ok := tableSet(prefix + value); ok {
			return set, (prefix == "p:" || prefix == "pi:") && javaBMPProperty(value), nil
		}
		return nil, false, fmt.Errorf("invalid Java character property %q", name)
	}
	scriptBlock := func(prefix, value string) (runeSet, bool, error) {
		key := prefix + strings.ToUpper(value)
		if alias, ok := tables.Aliases[key]; ok {
			key = alias
		}
		return lookup("", key)
	}
	if key, value, ok := strings.Cut(name, "="); ok {
		switch strings.ToLower(key) {
		case "sc", "script":
			return scriptBlock("sc:", value)
		case "blk", "block":
			return scriptBlock("blk:", value)
		case "gc", "general_category":
			return lookup(kind+":", value)
		default:
			return nil, false, fmt.Errorf("invalid Java property %q", name)
		}
	}
	if strings.HasPrefix(name, "In") {
		return scriptBlock("blk:", name[2:])
	}
	unicodeKind := "u"
	if flags.insensitive {
		unicodeKind = "ui"
	}
	if strings.HasPrefix(name, "Is") {
		short := name[2:]
		if set, ok := tableSet(unicodeKind + ":" + strings.ToUpper(strings.ReplaceAll(short, "_", ""))); ok {
			return set, false, nil
		}
		if set, ok := tableSet(kind + ":" + short); ok {
			return set, javaBMPProperty(short), nil
		}
		return scriptBlock("sc:", short)
	}
	if flags.unicodeClass {
		if set, ok := tableSet(unicodeKind + ":" + strings.ToUpper(name)); ok {
			switch strings.ToUpper(name) {
			case "ALNUM", "ALPHA", "BLANK", "CNTRL", "DIGIT", "GRAPH", "LOWER", "PRINT", "PUNCT", "SPACE", "UPPER", "XDIGIT":
				return set, false, nil
			}
		}
	}
	return lookup(kind+":", name)
}

func javaBMPProperty(name string) bool {
	switch name {
	case "L1", "ASCII", "Alnum", "Alpha", "Blank", "Cntrl", "Digit", "Graph", "Lower", "Print", "Punct", "Space", "Upper", "XDigit":
		return true
	}
	return false
}
