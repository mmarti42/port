package requestprocessor

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"sync"
)

//go:embed canonical17.json.gz
var canonicalTable []byte

type canonicalData struct {
	JavaVersion string
	MaxLength   int
	Classes     []string
	Joins       []int
	Sequences   map[string]rune
}

var canonical17 = sync.OnceValue(func() canonicalData {
	reader, err := gzip.NewReader(bytes.NewReader(canonicalTable))
	if err != nil {
		panic(err)
	}
	defer reader.Close()
	var data canonicalData
	if err = json.NewDecoder(reader).Decode(&data); err != nil {
		panic(err)
	}
	return data
})

// A singleton satisfies NFCCharProperty only when that character is its
// entire grapheme. Whether a second code point joins the first depends on
// their two grapheme classes. Group identical continuations into one guard.
type graphemeStart struct {
	first  runeSet
	suffix string
}

var canonicalSingletons = sync.OnceValue(func() []graphemeStart { return canonicalStarts(runeSet.regex) })
var canonicalUnitSingletons = sync.OnceValue(func() []graphemeStart {
	return canonicalStarts((&patternParser{utf16Mode: true}).renderSet)
})

func canonicalStarts(render func(runeSet) string) []graphemeStart {
	data := canonical17()
	grouped := map[int]runeSet{}
	for i, name := range data.Classes {
		mask := data.Joins[i]
		grouped[mask] = union(grouped[mask], graphemeSets()[name])
	}
	var masks []int
	for mask := range grouped {
		masks = append(masks, mask)
	}
	sort.Ints(masks)
	var rules []graphemeStart
	for _, mask := range masks {
		suffix := ""
		if mask != 0 {
			var following runeSet
			for i, name := range data.Classes {
				if mask&(1<<i) != 0 {
					following = union(following, graphemeSets()[name])
				}
			}
			suffix = "(?!" + render(following) + ")"
		}
		rules = append(rules, graphemeStart{grouped[mask], suffix})
	}
	return rules
}

type canonicalTrie struct {
	terminal bool
	children map[rune]*canonicalTrie
}

// Fixed literals add equally to a lookbehind's minimum and maximum length.
// A single required NFC property adds one to the minimum only. In that case
// the JDK never evaluates this lookbehind, even with a literal prefix/suffix.
func (p *patternParser) canonicalBetweenLiterals(start, end int) bool {
	if start > p.lastCanonicalStart || end < p.lastCanonicalEnd {
		return false
	}
	for _, part := range [][]rune{p.input[start:p.lastCanonicalStart], p.input[p.lastCanonicalEnd:end]} {
		for _, c := range part {
			if strings.ContainsRune(`\[]()^$.*+?{}|#`, c) {
				return false
			}
		}
	}
	return true
}

func (node *canonicalTrie) insert(text string) {
	for _, cp := range text {
		if node.children == nil {
			node.children = make(map[rune]*canonicalTrie)
		}
		child := node.children[cp]
		if child == nil {
			child = &canonicalTrie{}
			node.children[cp] = child
		}
		node = child
	}
	node.terminal = true
}
func (node *canonicalTrie) regex(render func(runeSet) string) string {
	if len(node.children) == 0 {
		return ""
	}
	// Most Hangul syllables have the same set of trailing Jamo. Merge
	// branches sharing a suffix and let Java try longer prefixes first.
	grouped := map[string]runeSet{}
	for cp, child := range node.children {
		suffix := child.regex(render)
		grouped[suffix] = append(grouped[suffix], runeSpan{cp, cp})
	}
	var choices []string
	for suffix, first := range grouped {
		choices = append(choices, render(union(first))+suffix)
	}
	slices.Sort(choices)
	expr := "(?:" + strings.Join(choices, "|") + ")"
	if node.terminal {
		expr += "?"
	}
	return expr
}

func (p *patternParser) propertyAtom(set runeSet, outsideClass bool) patternAtom {
	if !outsideClass || !p.flags.canonical {
		return setAtom(set)
	}
	p.canonicalVersion++
	p.lastCanonicalSet = set
	if len(intersect(set, span(0xdc00, 0xdfff))) != 0 {
		p.canonicalSurrogates = true
	}
	var trie canonicalTrie
	for text, cp := range canonical17().Sequences {
		if set.contains(cp) {
			trie.insert(text)
		}
	}
	var alternatives []string
	if len(trie.children) > 0 {
		alternatives = append(alternatives, trie.regex(p.renderSet))
	}
	starts := canonicalSingletons
	if p.utf16Mode {
		starts = canonicalUnitSingletons
	}
	for _, rule := range starts() {
		if first := intersect(set, rule.first); len(first) > 0 {
			alternatives = append(alternatives, p.renderSet(first)+rule.suffix)
		}
	}
	if len(alternatives) == 0 {
		p.lastCanonicalAtom = `(?!)`
	} else {
		p.lastCanonicalAtom = "(?:" + strings.Join(alternatives, "|") + ")"
	}
	wide := len(set) > 0 && (set[len(set)-1].hi > 0xffff || len(intersect(set, span(0xd800, 0xdfff))) > 0)
	return patternAtom{regex: p.lastCanonicalAtom, width: lookWidth{min: 1, broad: wide, nondeterministic: true}}
}
