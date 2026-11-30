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
	observesStart                                    bool
	group, nondeterministic, broad, invalid, unknown bool
}

func (atom patternAtom) lookWidth() lookWidth {
	if atom.literal != nil {
		return lookWidth{min: 1, max: 1, singleChar: true, broad: requiresSupplementaryNode(*atom.literal)}
	}
	if atom.isSet {
		return lookWidth{min: 1, max: 1, singleChar: true, broad: len(atom.set) > 0 && (atom.set[len(atom.set)-1].hi > 0xffff || len(intersect(atom.set, span(0xd800, 0xdfff))) > 0)}
	}
	width := atom.width
	if !width.group {
		// Zero-width expressions and special atoms may observe a failed
		// candidate, for example through a retained capture or a bounds error.
		width.observesStart = true
	}
	return width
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
	a.observesStart = a.observesStart || b.observesStart
	// Preserve the exact result of unchecked addition, including propagation
	// out of a group. A checked repeat can use Curly.study's saturation rule.
	uncheckedWrap := a.min <= math.MaxUint32 && (b.checkedPeak == 0 || b.min >= wrappedLookMinimum)
	if a.min > math.MaxInt32 && !uncheckedWrap {
		a.unknown = true
		a.min = math.MaxInt32
	}

	return a
}
func (a lookWidth) alternate(b lookWidth) lookWidth {
	width := lookWidth{
		checkedPeak: max(a.checkedPeak, b.checkedPeak),
		min:         min(a.min, b.min), max: max(a.max, b.max),
		invalid:       a.invalid || b.invalid,
		unknown:       a.unknown || b.unknown,
		observesStart: a.observesStart || b.observesStart,
		broad:         a.broad || b.broad, nondeterministic: true,
	}
	if a.min >= wrappedLookMinimum || b.min >= wrappedLookMinimum {
		// Branch.study compares the signed TreeInfo values. Its initial
		// maximum is -1, even when every branch maximum wrapped below -1.
		width.min = int64(uint32(min(int32(a.min), int32(b.min))))
		width.max = int64(uint32(max(int32(-1), int32(a.max), int32(b.max))))
	}
	return width
}
func (a lookWidth) repeat(q string, possessive bool) lookWidth {
	if q == "" {
		return a
	}
	if a.group && !possessive && (q == "?" || q == "??") && a.min >= wrappedLookMinimum {
		// JDK compiles an optional group into a Branch with an empty arm.
		return a.alternate(lookWidth{})
	}
	if a.min >= wrappedLookMinimum {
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
	optimizedCharGreedy := a.singleChar && !lazy && !possessive && (q == "+" || q == "*" || strings.HasSuffix(q, ",}"))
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
	// when Pattern.findSupplementary sees a literal in the remaining source.
	hasSupplementary := false
	for _, cp := range p.input[bodyStart:] {
		if requiresSupplementaryNode(cp) {
			hasSupplementary = true
			break
		}
	}
	var endGuard string
	signedMax := int64(int32(width.max))
	if width.min >= wrappedLookMinimum {
		// Behind's initial position is always negative for Integer.MIN_VALUE.
		// A fixed sequence of consuming character predicates longer than a
		// Java String cannot finish, including inside one enclosing capture.
		if (!hasSupplementary && width.min == wrappedLookMinimum) || (!width.nondeterministic && !width.observesStart) {
			return p.emptyLookbehind(negative, first, last), nil
		}
		if hasSupplementary || width.observesStart || signedMax < 0 {
			return patternAtom{}, fmt.Errorf("%w: Java lookbehind with observable minimum overflow", ErrUnsupportedRegex)
		}
		// For rmin = MIN_VALUE + k, Behind's first index wraps negative
		// exactly when end >= k. At shorter offsets it starts beyond end.
		// A consuming alternative without observable assertions or captures
		// can only finish at end from a start at or before that offset.
		endGuard = fmt.Sprintf("(?<![\\s\\S]{%d})", width.min-wrappedLookMinimum)
		width.min = 0
		p.utf16Lookbehind = true
	}
	// Behind computes max(0, end - rmax) with signed 32-bit arithmetic.
	// For a negative rmax, the interval stays empty until this subtraction
	// wraps. At and after that exact UTF-16 position, its lower end is zero.
	var forwardBudget int
	if hasSupplementary && signedMax == math.MinInt32 {
		// Negating MIN_VALUE twice in countChars leaves a negative loop
		// bound. JDK visits only the position at the end of the assertion.
		width.max = 0
	} else if hasSupplementary && signedMax < 0 {
		// BehindS calls countChars(input, end, -rmax) in the forward
		// direction. The candidate's backward distance must fit in the
		// number of units counted ahead. When the code-point budget covers
		// the minimum spelling, checking its unit length ahead is exact.
		fixed, units, ok := p.shortestLiteralRun(bodyStart)
		if ok && units <= -signedMax {
			body = fixed
			width.max = width.min
			endGuard = fmt.Sprintf("(?=[\\s\\S]{%d})", units)
		} else {
			forwardBudget = int(-signedMax)
			width.max = math.MaxInt32
		}
		p.utf16Lookbehind = true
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
	if forwardBudget > 0 {
		if p.lookbehindWindows == nil {
			p.lookbehindWindows = make(map[string]int)
		}
		p.lookbehindWindows[marker] = forwardBudget
		// In a right-to-left assertion the step executes before the reference.
		// Stop expanding its window as soon as the JDK lower bound is crossed.
		step = "(?:\\k<" + marker + ">" + step + ")"
	}
	text := "(?:(?<" + marker + ">)(" + prefix + "(?=(?:" + body + ")\\k<" + marker + ">)" + step + window + endGuard + "))"
	return patternAtom{regex: text}, nil
}
