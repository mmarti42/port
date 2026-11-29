package requestprocessor

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/mmarti42/port/internal/requestprocessor/regexp2"
)

//go:embed grapheme17.json.gz
var graphemeTable []byte

var errJavaGraphemeBounds = errors.New("Java grapheme boundary read beyond the UTF-16 input")

// IsJavaMatchBoundsError identifies a StringIndexOutOfBoundsException from
// the original JDK matcher. Ranger's callers handle this separately from
// unsupported patterns and native execution errors.
func IsJavaMatchBoundsError(err error) bool {
	return errors.Is(err, errJavaGraphemeBounds) || errors.Is(err, errJavaRefBounds)
}

var graphemeSets = sync.OnceValue(func() map[string]runeSet {
	reader, err := gzip.NewReader(bytes.NewReader(graphemeTable))
	if err != nil {
		panic(err)
	}
	defer reader.Close()
	var data struct{ Sets map[string][]rune }
	if err = json.NewDecoder(reader).Decode(&data); err != nil {
		panic(err)
	}
	sets := make(map[string]runeSet, len(data.Sets))
	for name, ranges := range data.Sets {
		for i := 0; i < len(ranges); i += 2 {
			sets[name] = append(sets[name], runeSpan{ranges[i], ranges[i+1]})
		}
	}
	return sets
})

// Form one atomic Java extended grapheme cluster from the current input
// position. GB11 preserves pictographic state across spacing marks in this
// JDK. A prepend starts a cluster without that state.
var graphemeAtom = sync.OnceValue(func() string { return renderGrapheme(runeSet.regex) })
var graphemeUnitAtom = sync.OnceValue(func() string {
	return renderGrapheme((&patternParser{utf16Mode: true}).renderSet)
})

func renderGrapheme(render func(runeSet) string) string {
	set := func(names ...string) runeSet {
		var result runeSet
		for _, name := range names {
			result = union(result, graphemeSets()[name])
		}
		return result
	}
	regex := func(names ...string) string { return render(set(names...)) }
	l, v, t := regex("L"), regex("V"), regex("T")
	hangul := l + "*(?:" + regex("LV") + v + "*" + t + "*|" + regex("LVT") + t + "*|" + v + "+" + t + "*)|" + l + "+|" + t + "+"
	ri := regex("RI")
	controls := set("CONTROL", "CR", "LF")
	glue := regex("EXTEND", "SPACINGMARK", "ZWJ")
	ordinary := "(?:" + hangul + "|" + ri + ri + "?|" + render(complement(controls)) + ")" + glue + "*"
	pict := regex("EXTENDED_PICTOGRAPHIC")
	pictCluster := pict + "(?:" + regex("EXTEND", "SPACINGMARK") + "|" + regex("ZWJ") + pict + "?)*"
	return "(?>\\r\\n|" + render(controls) + "|" + regex("PREPEND") + "+(?:" + ordinary + ")?|" + pictCluster + "|" + ordinary + ")"
}

var clusterMatcher = sync.OnceValue(func() *regexp2.Regexp {
	re := regexp2.MustCompile(graphemeAtom(), regexp2.None)
	re.MatchTimeout = time.Second
	return re
})

var unitClusterMatcher = sync.OnceValue(func() *regexp2.Regexp {
	re := regexp2.MustCompile(graphemeUnitAtom(), regexp2.None)
	re.MatchTimeout = time.Second
	return re
})

func configureGraphemeBoundary(re *regexp2.Regexp, p *patternParser, whole bool) {
	if !p.compoundBoundary {
		return
	}
	if !p.groupReference {
		for _, loop := range p.graphemeLoops {
			re.SetJavaLoop(loop.init, loop.body, loop.initialIterations)
		}
	}
	re.SetJavaEmptyLoopEnds(p.emptyLoopEnds)
	if !whole && len(p.input) > 0 && p.input[0] != '^' && !strings.HasPrefix(string(p.input), `\A`) {
		// JDK Start and StartS stop before a candidate whose remaining
		// UTF-16 length is shorter than Pattern.TreeInfo.minLength.
		re.JavaMinSearch = int(int32(p.lastWidth.min))
	}
	matcher := clusterMatcher
	if p.utf16Mode {
		re.JavaGraphemeUnitBase = surrogateBase
		matcher = unitClusterMatcher
	}
	re.JavaGraphemeEnd = func(input []rune, start int) (int, error) {
		if start >= len(input) {
			return 0, errJavaGraphemeBounds
		}
		match, err := matcher().FindRunesMatchStartingAt(input, start)
		if err != nil {
			return 0, err
		}
		if match == nil || match.Index != start {
			return 0, fmt.Errorf("missing grapheme at offset %d", start)
		}
		return start + match.Length, nil
	}
}

// When part of a compound pattern requires the scalar runner, guard search
// positions inside a surrogate pair. The scalar runner has no such offsets.
func (rule replacementRule) checkGraphemeSearch(input []rune, start int, m *regexp2.Match) error {
	end := len(input)
	if m != nil {
		end = m.Index
	}
	for _, r := range input[start:end] {
		if r > 0xffff {
			return fmt.Errorf("%w: Java search can retry inside a UTF-16 surrogate pair", ErrUnsupportedRegex)
		}
	}
	return nil
}

// The standalone \b{g} always finds an empty match at the start and then
// exactly one at the end of each cluster. It never splits a surrogate pair.
func (rule replacementRule) replaceGraphemeBoundaries(value string, all bool, trace ...*bool) (string, error) {
	replacementMatched(trace)
	empty, err := rule.regex.FindStringMatch("")
	if err != nil {
		return "", err
	}
	insert, err := javaReplacement(rule.replacement, empty, rule.names, rule.groups)
	if err != nil {
		return "", err
	}
	if !all || insert == "" {
		return insert + value, nil
	}
	var result strings.Builder
	result.WriteString(insert)
	re := clusterMatcher()
	cluster, err := re.FindStringMatch(value)
	for cluster != nil && err == nil {
		result.WriteString(cluster.String())
		result.WriteString(insert)
		cluster, err = re.FindNextMatch(cluster)
	}
	if err != nil {
		return "", err
	}
	return result.String(), nil
}
