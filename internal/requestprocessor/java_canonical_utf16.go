package requestprocessor

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"
)

type canonicalLeaf struct {
	set       runeSet
	skipPairs bool
}

func (p *patternParser) standaloneCanonical(pattern, source string) *canonicalLeaf {
	for source != p.lastCanonicalAtom {
		if !strings.HasPrefix(source, "(?:") || !strings.HasSuffix(source, ")") {
			return nil
		}
		source = source[3 : len(source)-1]
	}
	// For a lone NFCCharProperty JDK 17 sets hasSupplementary when copying
	// a literal supplementary code point or building a negated property
	// (\P). Bracket negation itself does not set the flag.
	leaf := &canonicalLeaf{set: p.lastCanonicalSet, skipPairs: p.negativeProperty}
	for _, cp := range pattern {
		if cp > 0xffff {
			leaf.skipPairs = true
			break
		}
	}
	return leaf
}

type graphemeClassRange struct {
	runeSpan
	class int
}

var classRanges = sync.OnceValue(func() []graphemeClassRange {
	var result []graphemeClassRange
	for i, name := range canonical17().Classes {
		for _, span := range graphemeSets()[name] {
			result = append(result, graphemeClassRange{span, i})
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].hi < result[j].hi })
	return result
})

func graphemeClass(cp rune) int {
	data := classRanges()
	index := sort.Search(len(data), func(i int) bool { return data[i].hi >= cp })
	return data[index].class
}
func (leaf *canonicalLeaf) match(units []uint16, from int) int {
	first := javaCodePoint(units, from)
	end := from + 1
	if first > 0xffff {
		end++
	}
	if end == len(units) || canonical17().Joins[graphemeClass(first)]&(1<<graphemeClass(javaCodePoint(units, end))) == 0 {
		if leaf.set.contains(first) {
			return end
		}
		return from
	}
	last := from
	var chars [4]rune
	chars[0] = first
	for width := 1; width < len(chars) && end < len(units); width++ {
		cp := javaCodePoint(units, end)
		end++
		if cp > 0xffff {
			end++
		}
		chars[width] = cp
		if composed, ok := canonical17().Sequences[string(chars[:width+1])]; ok && leaf.set.contains(composed) {
			last = end
		}
	}
	return last
}

type canonicalHit struct{ from, to int }

func (leaf *canonicalLeaf) search(value string, first bool) ([]uint16, []canonicalHit) {
	units := utf16.Encode([]rune(value))
	var hits []canonicalHit
	for pos := 0; pos < len(units); {
		if end := leaf.match(units, pos); end != pos {
			hits = append(hits, canonicalHit{pos, end})
			if first {
				break
			}
			pos = end
		} else if leaf.skipPairs && javaCodePoint(units, pos) > 0xffff {
			pos += 2
		} else {
			pos++
		}
	}
	return units, hits
}

type unpairedResult struct {
	units  []uint16
	offset int
}

func (e *unpairedResult) Error() string {
	return fmt.Sprintf("%v: Java result contains an unpaired UTF-16 surrogate at offset %d", ErrUnsupportedRegex, e.offset)
}
func (e *unpairedResult) Unwrap() error { return ErrUnsupportedRegex }

func checkedUTF16(units []uint16) (string, error) {
	for i := 0; i < len(units); i++ {
		if units[i] < 0xd800 || units[i] > 0xdfff {
			continue
		}
		if units[i] > 0xdbff || i+1 == len(units) || units[i+1] < 0xdc00 || units[i+1] > 0xdfff {
			return "", &unpairedResult{units, i}
		}
		i++
	}
	return string(utf16.Decode(units)), nil
}
func (leaf *canonicalLeaf) replace(value, replacement string, all bool) (string, error) {
	units, hits := leaf.search(value, !all)
	if len(hits) == 0 {
		return value, nil
	}
	var output []uint16
	last := 0
	for _, hit := range hits {
		output = append(output, units[last:hit.from]...)
		err := emitJavaReplacement(replacement, nil, 0, func(s string) { output = append(output, utf16.Encode([]rune(s))...) }, func(_ int) bool {
			output = append(output, units[hit.from:hit.to]...)
			return true
		})
		if err != nil {
			return "", err
		}
		last = hit.to
	}
	output = append(output, units[last:]...)
	return checkedUTF16(output)
}
