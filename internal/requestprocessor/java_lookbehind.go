package requestprocessor

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
)

// This exact sum wraps to Integer.MIN_VALUE in unchecked TreeInfo additions.
const wrappedLookMinimum int64 = 1 << 31

type lookWidth struct {
	min, max, checkedPeak                            int64
	singleChar                                       bool
	group, nondeterministic, broad, invalid, unknown bool
}

func (atom patternAtom) lookWidth() lookWidth {
	if atom.literal != nil {
		return lookWidth{min: 1, max: 1, singleChar: true, broad: requiresSupplementaryNode(*atom.literal)}
	}
	if atom.isSet {
		return lookWidth{min: 1, max: 1, singleChar: true, broad: len(atom.set) > 0 && (atom.set[len(atom.set)-1].hi > 0xffff || len(intersect(atom.set, span(0xd800, 0xdfff))) > 0)}
	}
	return atom.width
}
func (a lookWidth) concat(b lookWidth) lookWidth {
	if b.checkedPeak > 0 {
		// Curly and GroupCurly reject signed overflow against the preceding
		// maximum. Ordinary character-greedy nodes instead add with int wrap.
		if a.max > math.MaxInt32 {
			a.unknown = true
		} else if b.checkedPeak > math.MaxInt32-a.max {
			a.invalid = true
		}
		a.checkedPeak = max(a.checkedPeak, a.max+b.checkedPeak)
	}
	a.singleChar = false
	a.min += b.min
	a.max += b.max
	a.invalid = a.invalid || b.invalid
	a.unknown = a.unknown || b.unknown
	a.broad = a.broad || b.broad
	a.nondeterministic = a.nondeterministic || b.nondeterministic
	// Preserve the exact result of unchecked addition, including propagation
	// out of a group. A checked repeat can use Curly.study's saturation rule.
	uncheckedWrap := a.min == wrappedLookMinimum && (b.checkedPeak == 0 || b.min == wrappedLookMinimum)
	if a.min > math.MaxInt32 && !uncheckedWrap {
		a.unknown = true
		a.min = math.MaxInt32
	}

	return a
}
func (a lookWidth) alternate(b lookWidth) lookWidth {
	return lookWidth{
		checkedPeak: max(a.checkedPeak, b.checkedPeak),
		min:         min(a.min, b.min), max: max(a.max, b.max),
		invalid: a.invalid || b.invalid,
		unknown: a.unknown || b.unknown || a.min == wrappedLookMinimum || b.min == wrappedLookMinimum,
		broad:   a.broad || b.broad, nondeterministic: true,
	}
}
func (a lookWidth) repeat(q string, possessive bool) lookWidth {
	if q == "" {
		return a
	}
	if a.min == wrappedLookMinimum {
		a.unknown = true
		return a
	}
	lazy := len(q) > 1 && strings.HasSuffix(q, "?")
	if lazy {
		q = q[:len(q)-1]
	}
	var lo, hi int64
	switch q {
	case "?":
		hi = 1
	case "*":
		hi = math.MaxInt32
	case "+":
		lo, hi = 1, math.MaxInt32
	default:
		pair := strings.Split(strings.Trim(q, "{}"), ",")
		lo, _ = strconv.ParseInt(pair[0], 10, 32)
		hi = lo
		if len(pair) == 2 {
			if pair[1] == "" {
				hi = math.MaxInt32
			} else {
				hi, _ = strconv.ParseInt(pair[1], 10, 32)
			}
		}
	}
	// JDK compiles a repeated nondeterministic group into Loop. Loop.study
	// invalidates a lookbehind, even with a fixed written bound such as {1}.
	if a.group && a.nondeterministic && !possessive && q != "?" {
		a.invalid = true
	}
	if hi > 0 && a.max > math.MaxInt64/hi {
		a.unknown = true
		return a
	}
	newMin, newMax := a.min*lo, a.max*hi
	optimizedCharGreedy := a.singleChar && !lazy && !possessive && (q == "+" || q == "*" || q == "{0,}" || q == "{1,}")
	if q != "?" && !optimizedCharGreedy {
		a.checkedPeak = newMax
		if int32(newMax) < 0 {
			a.invalid = true
		}
	}
	a.singleChar = false
	if newMin > math.MaxInt32 || newMax > math.MaxInt32 {
		// The exact JDK maximum depends on its int arithmetic and Curly vs
		// optimized character-greedy node. Diagnose unusual nested bounds.
		a.unknown = true
	}
	a.min, a.max = min(newMin, int64(math.MaxInt32)), min(newMax, int64(math.MaxInt32))
	a.nondeterministic = a.nondeterministic || lo != hi
	return a
}

// A leading greedy repetition of a literal, followed by fixed literals,
// has a nearest possible match consisting of exactly its minimum spelling.
// Restrict the reduction to that grammar, with ordinary literal comparison.
func (p *patternParser) shortestLiteralRun(start int) (string, int64, bool) {
	if p.flags.insensitive || p.flags.comments {
		return "", 0, false
	}
	part := patternParser{input: p.input[start : p.index-1]}
	var body strings.Builder
	var units int64
	first := true
	for part.peek() >= 0 {
		cp := part.take()
		if strings.ContainsRune(`\[]()|.^$*+?{}`, cp) || utf16.RuneLen(cp) < 1 {
			return "", 0, false
		}
		q, possessive, err := part.quantifier()
		if err != nil || possessive {
			return "", 0, false
		}
		if first {
			first = false
			switch q {
			case "*", "{0,}":
				continue
			case "+", "{1,}":
			default:
				return "", 0, false
			}
		} else if q != "" {
			return "", 0, false
		}
		units += int64(utf16.RuneLen(cp))
		body.WriteString(p.renderSet(span(cp, cp)))
	}
	return body.String(), units, !first
}

// Keep group numbers and aliases available to later references without
// compiling or executing an unreachable body with a potentially huge repeat.
func (p *patternParser) emptyLookbehind(negative bool, first, last int) patternAtom {
	if first > last {
		if negative {
			return patternAtom{regex: "(?=)"}
		}
		return patternAtom{regex: "(?!)"}
	}
	var body strings.Builder
	if negative {
		body.WriteString("(?!(?!)")
	} else {
		body.WriteString("(?=(?!)")
	}
	for group := first; group <= last; group++ {
		fmt.Fprintf(&body, "(?<%d>)", group)
		if p.unicodeBackrefs[group] {
			fmt.Fprintf(&body, "(?<%s>)", unicodeRefName(group))
		}
	}
	body.WriteByte(')')
	return patternAtom{regex: body.String()}
}

func (p *patternParser) forwardLookbehind(body string, negative bool, first, last int, width lookWidth, bodyStart int) (patternAtom, error) {
	// Behind walks UTF-16 units. BehindS walks code points and is selected
	// when the source of this assertion contains a literal supplementary rune.
	hasSupplementary := false
	for _, cp := range p.input[bodyStart : p.index-1] {
		if cp > 0xffff {
			hasSupplementary = true
			break
		}
	}
	if width.min == wrappedLookMinimum {
		if hasSupplementary {
			return patternAtom{}, fmt.Errorf("%w: supplementary Java lookbehind minimum overflow", ErrUnsupportedRegex)
		}
		// For every valid Java index, end - Integer.MIN_VALUE is negative.
		// Behind starts below its nonnegative lower bound and never runs cond.
		return p.emptyLookbehind(negative, first, last), nil
	}
	// Behind computes max(0, end - rmax) with signed 32-bit arithmetic.
	// For a negative rmax, the interval stays empty until this subtraction
	// wraps. At and after that exact UTF-16 position, its lower end is zero.
	var endGuard string
	signedMax := int64(int32(width.max))
	if hasSupplementary && signedMax < 0 && signedMax != math.MinInt32 {
		// BehindS calls countChars(input, end, -rmax) in the forward
		// direction. The candidate's backward distance must fit in the
		// number of units counted ahead. When the code-point budget covers
		// the minimum spelling, checking its unit length ahead is exact.
		fixed, units, ok := p.shortestLiteralRun(bodyStart)
		if !ok || units > -signedMax {
			return patternAtom{}, fmt.Errorf("%w: supplementary Java lookbehind width overflow", ErrUnsupportedRegex)
		}
		body = fixed
		width.max = width.min
		p.utf16Lookbehind = true
		endGuard = fmt.Sprintf("(?=[\\s\\S]{%d})", units)
	} else if signedMax < 0 {
		floor := signedMax - math.MinInt32
		if floor > width.min {
			p.utf16Lookbehind = true
			endGuard = fmt.Sprintf("(?<=[\\s\\S]{%d})", floor)
		}
		width.max = math.MaxInt32
	} else {
		width.max = signedMax
	}
	if width.max < width.min {
		return p.emptyLookbehind(negative, first, last), nil
	}
	p.utf16Lookbehind = p.utf16Lookbehind || width.broad && !hasSupplementary
	if p.lookbehindEnds == nil {
		p.lookbehindEnds = make(map[string][]string)
	}
	marker := "JavaLookbehindEnd" + strconv.Itoa(len(p.lookbehindEnds)+1)
	var captures []string
	for index := first; index <= last; index++ {
		captures = append(captures, strconv.Itoa(index))
		if p.unicodeBackrefs[index] {
			captures = append(captures, unicodeRefName(index))
		}
	}
	p.lookbehindEnds[marker] = captures
	window := fmt.Sprintf("{%d,%d}?", width.min, width.max)
	if width.max >= math.MaxInt32 {
		window = fmt.Sprintf("{%d,}?", width.min)
	}
	prefix := "?<="
	if negative {
		prefix = "?<!"
	}
	// The RTL window visits nearest starts first. The lookahead then runs
	// the original condition forward, ending at the saved input position.
	step := `[\s\S]`
	if p.utf16Mode && hasSupplementary {
		// BehindS counts code points backwards from the end. A low
		// surrogate consumes its preceding high surrogate when present.
		high := encodedUnitSet(span(0xd800, 0xdbff))
		low := encodedUnitSet(span(0xdc00, 0xdfff))
		step = "(?:" + high + low + "|(?<!" + high + ")" + low + "|(?!" + low + ")[\\s\\S])"
	}
	text := "(?:(?<" + marker + ">)(" + prefix + "(?=(?:" + body + ")\\k<" + marker + ">)" + step + window + endGuard + "))"
	return patternAtom{regex: text}, nil
}
