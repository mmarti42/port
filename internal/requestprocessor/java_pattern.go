package requestprocessor

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

type javaFlags struct{ insensitive, unicodeCase, unicodeClass, dotAll, multiline, unix, comments, canonical bool }
type patternParser struct {
	input                                                        []rune
	index, groups                                                int
	names                                                        map[string]int
	flags                                                        javaFlags
	bmpBoundary                                                  bool
	unicodeBackrefs                                              map[int]bool
	graphemeVersion                                              int
	compoundBoundary, trackGraphemeState, untrackedGraphemeState bool
	graphemeLoops                                                []javaLoop
	emptyLoopEnds                                                []string
	graphemeLoopCount                                            int
	groupReference                                               bool
	canonicalVersion                                             int
	canonicalSurrogates                                          bool
	lastCanonicalAtom                                            string
	lastCanonicalSet                                             runeSet
	lastCanonicalStart, lastCanonicalEnd                         int
	negativeProperty                                             bool
	lastWidth                                                    lookWidth
	lookbehindEnds                                               map[string][]string
	lookbehindWindows                                            map[string]int
	utf16Lookbehind, utf16Mode                                   bool
	isolatedSurrogates, codePointSearch                          bool
	previousMatchEnd                                             bool
	unitUnsupported                                              bool
}
type patternAtom struct {
	regex                string
	literal              *rune
	control, isSet       bool
	assertion, capturing bool
	backreference        bool
	set                  runeSet
	width                lookWidth
}

func javaPattern(pattern string) (string, *patternParser, error) {
	input := []rune(expandJavaQuotes(pattern))
	p := &patternParser{input: input, names: make(map[string]int), unicodeBackrefs: make(map[int]bool)}
	result, err := p.expression(false)
	if err == nil && (len(p.unicodeBackrefs) > 0 || p.compoundBoundary) {
		// A reference or grapheme boundary can occur after the subexpression
		// whose capture or successful match it observes. Revisit earlier atoms
		// once the first pass has identified those features.
		p = &patternParser{input: input, names: make(map[string]int), unicodeBackrefs: p.unicodeBackrefs, trackGraphemeState: p.compoundBoundary}
		result, err = p.expression(false)
	}
	if err == nil && p.compoundBoundary && p.untrackedGraphemeState {
		err = fmt.Errorf("%w: grapheme boundary with mutable Java submatch state", ErrUnsupportedRegex)
	}
	return result, p, err
}
func expandJavaQuotes(pattern string) string {
	var result strings.Builder
	quoted := false
	runes := []rune(pattern)
	for index := 0; index < len(runes); index++ {
		cp := runes[index]
		if cp == '\\' && index+1 < len(runes) {
			next := runes[index+1]
			if !quoted && next == 'Q' {
				quoted = true
				index++
				continue
			}
			if quoted && next == 'E' {
				quoted = false
				index++
				continue
			}
			if !quoted {
				result.WriteRune(cp)
				result.WriteRune(next)
				index++
				continue
			}
		}
		// BehindS selection in JDK Pattern sees a supplementary literal
		// inside a quoted region. Rewriting it as ASCII hex loses that fact.
		if quoted && cp <= 0xffff {
			result.WriteString(fmt.Sprintf(`\x{%x}`, cp))
		} else {
			result.WriteRune(cp)
		}
	}
	return result.String()
}
func (p *patternParser) peek() rune {
	for p.index < len(p.input) && p.flags.comments {
		cp := p.input[p.index]
		if strings.ContainsRune(" \t\n\r\f\v", cp) {
			p.index++
			continue
		}
		if cp == '#' {
			for p.index < len(p.input) {
				c := p.input[p.index]
				p.index++
				if c == '\n' || !p.flags.unix && strings.ContainsRune("\r\u0085\u2028\u2029", c) {
					break
				}
			}
			continue
		}
		break
	}
	if p.index == len(p.input) {
		return -1
	}
	return p.input[p.index]
}
func (p *patternParser) take() rune {
	cp := p.peek()
	if cp >= 0 {
		p.index++
	}
	return cp
}
func (p *patternParser) raw() rune {
	if p.index == len(p.input) {
		return -1
	}
	cp := p.input[p.index]
	p.index++
	return cp
}
func (p *patternParser) expression(group bool) (string, error) {
	var branches []string
	var width lookWidth
	for {
		branch, err := p.sequence()
		if err != nil {
			return "", err
		}
		branches = append(branches, branch)
		if len(branches) == 1 {
			width = p.lastWidth
		} else {
			width = width.alternate(p.lastWidth)
		}
		p.lastWidth = width
		switch p.peek() {
		case '|':
			p.take()
			continue
		case ')':
			if !group {
				return "", fmt.Errorf("unmatched Java closing group")
			}
			p.take()
			return strings.Join(branches, "|"), nil
		case -1:
			if group {
				return "", fmt.Errorf("unclosed Java group")
			}
			return strings.Join(branches, "|"), nil
		}
	}
}
func (p *patternParser) sequence() (string, error) {
	var result strings.Builder
	var width lookWidth
	var literals []rune
	runFlags := p.flags
	flush := func() {
		if len(literals) == 1 && javaGeneralSingle(literals[0], runFlags) {
			p.codePointSearch = true
		}
		for _, cp := range literals {
			result.WriteString(p.renderSet(foldLiteral(cp, runFlags, len(literals) > 1)))
		}
		literals = nil
	}
	for p.peek() >= 0 && p.peek() != ')' && p.peek() != '|' {
		flags := p.flags
		beforeGroups := p.groups
		beforeLoops := len(p.graphemeLoops)
		atom, err := p.atom()
		if err != nil {
			return "", err
		}
		if atom.control {
			flush()
			continue
		}
		quantifier, possessive, err := p.quantifier()
		if err != nil {
			return "", err
		}
		width = width.concat(atom.lookWidth().repeat(quantifier, possessive))
		if atom.literal != nil && quantifier == "" {
			if len(literals) > 0 && runFlags != flags {
				flush()
			}
			runFlags = flags
			literals = append(literals, *atom.literal)
			continue
		}
		flush()
		text := atom.regex
		if p.utf16Mode && atom.isSet {
			text = p.renderSet(atom.set)
		}
		if atom.literal != nil {
			if javaGeneralSingle(*atom.literal, flags) {
				p.codePointSearch = true
			}
			text = p.renderSet(foldLiteral(*atom.literal, flags, false))
		}
		if p.trackGraphemeState && quantifier != "" {
			if atom.width.group && !atom.assertion {
				// Pattern.group0 removes loops nested inside a quantified group
				// before adding the outer Loop to topClosureNodes.
				p.graphemeLoops = p.graphemeLoops[:beforeLoops]
			}
			single := atom.literal != nil || atom.isSet
			switch {
			case single && !possessive && (quantifier == "+" || quantifier == "*" || strings.HasSuffix(quantifier, ",}")):
				// JDK CharPropertyGreedy consumes directly, without accept.
			case single || atom.backreference:
				// Curly and Ques invoke character and backreference bodies as
				// independent submatches. A backreference may also match empty.
				text = "(?:" + text + p.endGraphemeSubmatch(1, 0) + ")"
			case atom.assertion:
				// A quantifier around Pos, Neg, Behind or independent Ques
				// writes Matcher.last at the end of the assertion itself.
				text = "(?>" + text + p.endGraphemeSubmatch(1, 0) + ")"
			case atom.width.group && (possessive || !atom.width.nondeterministic):
				// A deterministic group becomes GroupCurly even when its body is
				// empty. GroupTail records the end of each successful iteration.
				// Greedy and lazy optional groups instead use Branch.
				optional := quantifier == "?" || quantifier == "??"
				if possessive || !optional {
					first := beforeGroups + 1
					if !possessive && atom.capturing {
						// GroupCurly restores its own group on backtracking.
						// Captures completed inside its independent body survive.
						first++
					}
					text = "(?>" + text + p.endGraphemeSubmatch(first, p.groups) + ")"
				}
			case atom.width.group:
				// In a nondeterministic group, GroupTail records an ordinary
				// capture and restores it if the continuation fails. The VM
				// already performs that rollback for both outer and inner captures.
				if atom.width.min == 0 {
					// Loop and LazyLoop continue to their suffix as soon as an
					// iteration is empty, even before their written minimum.
					end := "JavaEmptyLoopEnd" + strconv.Itoa(len(p.emptyLoopEnds)+1)
					p.emptyLoopEnds = append(p.emptyLoopEnds, end)
					text += "(?<" + end + ">)"
				}
				if minimum, ok := memoizedLoopMinimum(quantifier); ok {
					p.graphemeLoopCount++
					suffix := strconv.Itoa(p.graphemeLoopCount)
					loop := javaLoop{"JavaLoopInit" + suffix, "JavaLoopBody" + suffix, max(1, minimum)}
					p.graphemeLoops = append(p.graphemeLoops, loop)
					result.WriteString(loopMarker(loop.init))
					text = loopMarker(loop.body) + text
				}
			default:
				p.untrackedGraphemeState = true
			}
		}
		if possessive {
			result.WriteString("(?>(?:" + text + ")" + quantifier + ")")
		} else {
			result.WriteString("(?:" + text + ")" + quantifier)
		}
	}
	flush()
	p.lastWidth = width
	return result.String(), nil
}
func (p *patternParser) atom() (patternAtom, error) {
	start := p.index
	cp := p.take()
	switch cp {
	case '(':
		return p.group()
	case '[':
		p.index--
		set, err := p.class()
		if !p.flags.canonical && (len(intersect(set, span(0xd800, 0xdfff))) > 0 || len(set) > 0 && set[len(set)-1].hi > 0xffff) {
			p.codePointSearch = true
		}
		if p.flags.canonical {
			// The JDK wraps this predicate in NFCCharProperty directly.
			// It skips newCharProperty's test for a non-BMP predicate.
			p.lastCanonicalStart, p.lastCanonicalEnd = start, p.index
		}
		return p.propertyAtom(set, true), err
	case '.':
		set := span(0, 0x10ffff)
		if !p.flags.dotAll {
			lines := span('\n', '\n')
			if !p.flags.unix {
				lines = union(lines, span('\r', '\r'), span(0x85, 0x85), span(0x2028, 0x2029))
			}
			set = intersect(set, complement(lines))
		}
		return setAtom(set), nil
	case '^':
		text := `\A`
		if p.flags.multiline {
			if p.flags.unix {
				text = `(?!\z)(?:\A|(?<=\n))`
			} else {
				text = `(?!\z)(?:\A|(?<=[\n\x85\u2028\u2029])|(?<=\r)(?!\n))`
			}
		}
		return patternAtom{regex: text}, nil
	case '$':
		return patternAtom{regex: p.endAnchor(p.flags.multiline)}, nil
	case '\\':
		version := p.canonicalVersion
		atom, err := p.escape(false)
		if version != p.canonicalVersion {
			p.lastCanonicalStart, p.lastCanonicalEnd = start, p.index
		}
		return atom, err
	case '*', '+', '?', '{':
		return patternAtom{}, fmt.Errorf("dangling Java quantifier")
	case -1:
		return patternAtom{}, fmt.Errorf("missing Java atom")
	default:
		return literalAtom(cp), nil
	}
}
func literalAtom(cp rune) patternAtom { return patternAtom{literal: &cp} }
func setAtom(set runeSet) patternAtom { return patternAtom{regex: set.regex(), set: set, isSet: true} }
func (p *patternParser) endAnchor(multiline bool) string {
	if p.flags.unix {
		if multiline {
			return `(?=\n|\z)`
		}
		return `(?=\n?\z)`
	}
	if multiline {
		return `(?=\z|\r|(?<!\r)\n|[\x85\u2028\u2029])`
	}
	return javaEnd
}
func (p *patternParser) group() (patternAtom, error) {
	saved := p.flags
	prefix := ""
	capture := false
	if p.peek() != '?' {
		capture = true
	} else {
		p.take()
		kind := p.take()
		if kind < 0 {
			return patternAtom{}, fmt.Errorf("incomplete Java group")
		}
		switch kind {
		case ':':
			prefix = "?:"
		case '=', '!', '>':
			prefix = "?" + string(kind)
		case '<':
			if p.peek() == '=' || p.peek() == '!' {
				prefix = "?<" + string(p.take())
			} else {
				var name strings.Builder
				for p.peek() >= 0 && p.peek() != '>' {
					name.WriteRune(p.take())
				}
				if p.take() != '>' || !validGroupName(name.String()) {
					return patternAtom{}, fmt.Errorf("invalid Java group name")
				}
				if _, exists := p.names[name.String()]; exists {
					return patternAtom{}, fmt.Errorf("duplicate Java group name")
				}
				p.names[name.String()] = p.groups + 1
				capture = true
			}
		default:
			p.index--
			negative := false
			seen := false
			for {
				flag := p.take()
				if flag == '-' && !negative {
					negative = true
					continue
				}
				if flag == ')' || flag == ':' {
					if !seen {
						return patternAtom{}, fmt.Errorf("empty Java flags")
					}
					if flag == ')' {
						return patternAtom{control: true}, nil
					}
					prefix = "?:"
					break
				}
				seen = true
				enable := !negative
				switch flag {
				case 'i':
					p.flags.insensitive = enable
				case 'u':
					p.flags.unicodeCase = enable
				case 'U':
					p.flags.unicodeClass = enable
					p.flags.unicodeCase = enable
				case 's':
					p.flags.dotAll = enable
				case 'm':
					p.flags.multiline = enable
				case 'd':
					p.flags.unix = enable
				case 'x':
					p.flags.comments = enable
				case 'c':
					p.flags.canonical = enable
				default:
					return patternAtom{}, fmt.Errorf("invalid Java inline flags")
				}
			}
		}
	}
	if capture {
		p.groups++
		prefix = "?<" + strconv.Itoa(p.groups) + ">"
	}
	beforeGroups := p.groups
	beforeLoops := len(p.graphemeLoops)
	beforeCanonical := p.canonicalVersion
	beforeSurrogates := p.canonicalSurrogates
	bodyStart := p.index
	body, err := p.expression(true)
	width := p.lastWidth
	p.flags = saved
	if err != nil {
		return patternAtom{}, err
	}
	if prefix == "?<=" || prefix == "?<!" {
		// LookBehindEndNode compares the end position without setting Matcher.last.
		p.graphemeLoops = p.graphemeLoops[:beforeLoops]
		if width.invalid {
			return patternAtom{}, fmt.Errorf("Java lookbehind has no obvious maximum length")
		}
		if width.unknown {
			return patternAtom{}, fmt.Errorf("%w: Java lookbehind width overflow", ErrUnsupportedRegex)
		}
		if p.canonicalVersion != beforeCanonical {
			// The JDK assigns min width one and max width zero to a single
			// NFCCharProperty. Behind's search interval is therefore empty.
			if p.canonicalVersion == beforeCanonical+1 && p.canonicalBetweenLiterals(bodyStart, p.index-1) {
				p.canonicalVersion, p.canonicalSurrogates = beforeCanonical, beforeSurrogates
				if prefix == "?<!" {
					return patternAtom{regex: "(?=)"}, nil
				}
				return patternAtom{regex: "(?!)"}, nil
			}
		}
		atom, err := p.forwardLookbehind(body, prefix == "?<!", beforeGroups+1, p.groups, width, bodyStart)
		atom.assertion = true
		return atom, err
	}
	if capture && p.unicodeBackrefs[beforeGroups] {
		body = "(?<" + unicodeRefName(beforeGroups) + ">" + body + ")"
	}
	if prefix == "?=" || prefix == "?!" || prefix == "?<=" || prefix == "?<!" {
		width = lookWidth{}
	}
	width.group = true
	width.observesStart = width.observesStart || capture && width.min < wrappedLookMinimum || prefix == "?=" || prefix == "?!" || prefix == "?>"
	assertion := prefix == "?=" || prefix == "?!" || prefix == "?>"
	if p.trackGraphemeState && assertion {
		// The assertion or atomic body terminates at Pattern.accept.
		body = "(?:" + body + ")" + p.endGraphemeSubmatch(beforeGroups+1, p.groups)
	}
	return patternAtom{regex: "(" + prefix + body + ")", width: width, assertion: assertion, capturing: capture}, nil
}

func (p *patternParser) endGraphemeSubmatch(first, last int) string {
	if first > last {
		return `\B`
	}
	if p.lookbehindEnds == nil {
		p.lookbehindEnds = make(map[string][]string)
	}
	// A successful independent body leaves its capture slots in Matcher.groups
	// when the caller later backtracks. Commit them at this position, as at
	// the end of a successful forward lookbehind condition.
	marker := "JavaSubmatchEnd" + strconv.Itoa(len(p.lookbehindEnds)+1)
	for i := first; i <= last; i++ {
		p.lookbehindEnds[marker] = append(p.lookbehindEnds[marker], strconv.Itoa(i))
		if p.unicodeBackrefs[i] {
			p.lookbehindEnds[marker] = append(p.lookbehindEnds[marker], unicodeRefName(i))
		}
	}
	return `\B(?<` + marker + `>)\k<` + marker + `>`
}
func (p *patternParser) quantifier() (string, bool, error) {
	var text string
	switch p.peek() {
	case '*', '+', '?':
		text = string(p.take())
	case '{':
		p.take()
		// Pattern.closure uses skip(), not read(), for the first digit;
		// COMMENTS therefore does not remove whitespace immediately after '{'.
		if p.index == len(p.input) || p.input[p.index] < '0' || p.input[p.index] > '9' {
			return "", false, fmt.Errorf("invalid Java repetition")
		}
		var digits strings.Builder
		for p.peek() >= '0' && p.peek() <= '9' {
			digits.WriteRune(p.take())
		}
		if digits.Len() == 0 {
			return "", false, fmt.Errorf("invalid Java repetition")
		}
		first := digits.String()
		low, err := strconv.ParseInt(first, 10, 32)
		if err != nil {
			return "", false, err
		}
		text = "{" + first
		if p.peek() == ',' {
			p.take()
			digits.Reset()
			for p.peek() >= '0' && p.peek() <= '9' {
				digits.WriteRune(p.take())
			}
			second := digits.String()
			if second != "" {
				high, err := strconv.ParseInt(second, 10, 32)
				if err != nil || high < low {
					return "", false, fmt.Errorf("invalid Java repetition range")
				}
			}
			text += "," + second
		}
		if p.take() != '}' {
			return "", false, fmt.Errorf("unclosed Java repetition")
		}
		text += "}"
	default:
		return "", false, nil
	}
	if p.peek() == '?' {
		text += "?"
		p.take()
	} else if p.peek() == '+' {
		p.take()
		return text, true, nil
	}
	return text, false, nil
}
func (p *patternParser) escape(inClass bool) (patternAtom, error) {
	cp := p.raw()
	if cp < 0 {
		return patternAtom{}, fmt.Errorf("trailing Java escape")
	}
	if cp == 'N' {
		if p.take() != '{' {
			return patternAtom{}, fmt.Errorf("Java character name requires braces")
		}
		start := p.index
		for next := p.take(); next >= 0; next = p.take() {
			if next != '}' {
				continue
			}
			name := string(p.input[start : p.index-1])
			value, ok := javaCodePointOf(name)
			if !ok {
				return patternAtom{}, fmt.Errorf("unknown Java character name %q", name)
			}
			if value >= 0xd800 && value <= 0xdfff {
				p.isolatedSurrogates = true
			}
			return literalAtom(value), nil
		}
		return patternAtom{}, fmt.Errorf("unclosed Java character name")
	}
	if strings.ContainsRune("dDsSwWhHvV", cp) {
		var set runeSet
		lower := cp
		if cp >= 'A' && cp <= 'Z' {
			lower = cp + 32
		}
		switch lower {
		case 'd':
			if p.flags.unicodeClass {
				set = mustSet("u:DIGIT")
			} else {
				set = span('0', '9')
			}
		case 's':
			if p.flags.unicodeClass {
				set = mustSet("u:WHITESPACE")
			} else {
				set = union(span('\t', '\r'), span(' ', ' '))
			}
		case 'w':
			if p.flags.unicodeClass {
				set = mustSet("u:WORD")
			} else {
				set = union(span('a', 'z'), span('A', 'Z'), span('0', '9'), span('_', '_'))
			}
		case 'h':
			set = union(span('\t', '\t'), span(' ', ' '), span(0xa0, 0xa0), span(0x1680, 0x1680), span(0x180e, 0x180e), span(0x2000, 0x200a), span(0x202f, 0x202f), span(0x205f, 0x205f), span(0x3000, 0x3000))
		case 'v':
			set = union(span('\n', '\r'), span(0x85, 0x85), span(0x2028, 0x2029))
		}
		if cp != lower {
			set = complement(set)
		}
		if (!inClass || !p.flags.canonical) && (cp != lower || p.flags.unicodeClass && (lower == 'd' || lower == 's' || lower == 'w')) {
			p.codePointSearch = true
		}
		return setAtom(set), nil
	}
	if cp == 'p' || cp == 'P' {
		var name strings.Builder
		if p.peek() == '{' {
			p.take()
			for p.peek() >= 0 && p.peek() != '}' {
				name.WriteRune(p.take())
			}
			if p.take() != '}' {
				return patternAtom{}, fmt.Errorf("unclosed Java property")
			}
		} else {
			if p.peek() < 0 {
				return patternAtom{}, fmt.Errorf("missing Java property")
			}
			name.WriteRune(p.take())
		}
		set, bmp, err := propertySet(name.String(), p.flags)
		if cp == 'P' || !bmp && !p.flags.canonical {
			p.codePointSearch = true
		}
		if cp == 'P' {
			p.negativeProperty = true
			set = complement(set)
		}
		return p.propertyAtom(set, !inClass), err
	}
	if cp >= '1' && cp <= '9' && !inClass {
		p.groupReference = true
		number := int(cp - '0')
		for p.peek() >= '0' && p.peek() <= '9' {
			candidate := number*10 + int(p.peek()-'0')
			if candidate > p.groups {
				break
			}
			p.take()
			number = candidate
		}
		if number > p.groups {
			return patternAtom{regex: `(?!)`, width: lookWidth{invalid: true}}, nil
		}
		return p.backreference(number), nil
	}
	if cp == 'k' && !inClass {
		p.groupReference = true
		if p.take() != '<' {
			return patternAtom{}, fmt.Errorf("invalid Java named reference")
		}
		var name strings.Builder
		for p.peek() >= 0 && p.peek() != '>' {
			name.WriteRune(p.take())
		}
		if p.take() != '>' {
			return patternAtom{}, fmt.Errorf("unclosed Java reference")
		}
		number, exists := p.names[name.String()]
		if !exists {
			return patternAtom{}, fmt.Errorf("undefined Java group")
		}
		return p.backreference(number), nil
	}
	if !inClass {
		switch cp {
		case 'A', 'G', 'z':
			p.previousMatchEnd = p.previousMatchEnd || cp == 'G'
			return patternAtom{regex: `\` + string(cp)}, nil
		case 'Z':
			return patternAtom{regex: p.endAnchor(false)}, nil
		case 'R':
			return patternAtom{regex: `(?:\r\n|[\n\v\f\r\x85\u2028\u2029])`, width: lookWidth{min: 1, max: 2, nondeterministic: true}}, nil
		case 'b', 'B':
			if p.peek() == '{' {
				if cp == 'b' && p.index+3 <= len(p.input) && string(p.input[p.index:p.index+3]) == "{g}" {
					p.index += 3
					p.compoundBoundary = true
					return patternAtom{regex: `\b`}, nil
				}
				return patternAtom{}, fmt.Errorf("invalid Java grapheme boundary")
			}
			return patternAtom{regex: p.wordBoundary(cp == 'B')}, nil
		case 'X':
			p.graphemeVersion++
			// Pattern.XGrapheme.study increments only minLength, then
			// clears deterministic. The JDK leaves maxLength unchanged.
			atom := graphemeAtom
			if p.utf16Mode {
				atom = graphemeUnitAtom
			}
			return patternAtom{regex: atom(), width: lookWidth{min: 1, broad: true, nondeterministic: true}}, nil
		}
	}
	switch cp {
	case 't':
		return literalAtom('\t'), nil
	case 'n':
		return literalAtom('\n'), nil
	case 'r':
		return literalAtom('\r'), nil
	case 'f':
		return literalAtom('\f'), nil
	case 'a':
		return literalAtom(7), nil
	case 'e':
		return literalAtom(27), nil
	case 'c':
		next := p.raw()
		if next < 0 {
			return patternAtom{}, fmt.Errorf("incomplete Java control escape")
		}
		return literalAtom(next ^ 64), nil
	case 'x', 'u':
		count := 2
		if cp == 'u' {
			count = 4
		}
		var digits strings.Builder
		if cp == 'x' && p.peek() == '{' {
			p.take()
			for p.peek() >= 0 && p.peek() != '}' {
				digits.WriteRune(p.take())
			}
			if p.take() != '}' {
				return patternAtom{}, fmt.Errorf("unclosed Java code point")
			}
		} else {
			for i := 0; i < count; i++ {
				next := p.take()
				if next < 0 {
					return patternAtom{}, fmt.Errorf("short Java hex escape")
				}
				digits.WriteRune(next)
			}
		}
		value, err := strconv.ParseUint(digits.String(), 16, 32)
		if err != nil || value > 0x10ffff {
			return patternAtom{}, fmt.Errorf("invalid Java hex escape")
		}
		r := rune(value)
		if cp == 'u' && r >= 0xd800 && r <= 0xdbff && p.index+6 <= len(p.input) && string(p.input[p.index:p.index+2]) == `\u` {
			low, err := strconv.ParseUint(string(p.input[p.index+2:p.index+6]), 16, 16)
			if err == nil && low >= 0xdc00 && low <= 0xdfff {
				p.index += 6
				r = utf16.DecodeRune(r, rune(low))
			}
		}
		if r >= 0xd800 && r <= 0xdfff {
			p.isolatedSurrogates = true
		}
		return literalAtom(r), nil
	case '0':
		first := p.raw()
		if first < '0' || first > '7' {
			return patternAtom{}, fmt.Errorf("invalid Java octal escape")
		}
		value := first - '0'
		for n := 1; n < 3; n++ {
			next := p.peek()
			if next < '0' || next > '7' || n == 2 && first > '3' {
				break
			}
			p.take()
			value = value*8 + next - '0'
		}
		return literalAtom(value), nil
	}
	if cp >= 'A' && cp <= 'Z' || cp >= 'a' && cp <= 'z' || cp >= '1' && cp <= '9' {
		return patternAtom{}, fmt.Errorf("invalid Java escape")
	}
	return literalAtom(cp), nil
}
func (p *patternParser) wordBoundary(negative bool) string {
	if !p.trackGraphemeState {
		p.unitUnsupported = true
		p.bmpBoundary = p.bmpBoundary || negative
	}
	word := union(mustSet("p:LD"), span('_', '_'))
	if p.flags.unicodeClass {
		word = mustSet("u:WORD")
	}
	w := p.renderSet(word)
	marks := mustSet("p:Mn")
	mark := p.renderSet(marks)
	// hasBaseCharacter scans UTF-16 units backwards. A supplementary base
	// leaves a low surrogate immediately before the mark and is not a base.
	base := intersect(mustSet("p:LD"), span(0, 0xffff)).regex()
	priorMark := mark
	if p.utf16Mode {
		priorMark = intersect(marks, span(0, 0xffff)).regex()
	}
	left := "(?:(?<=" + w + ")|(?<=" + base + priorMark + "+))"
	right := "(?:(?=" + w + ")|(?<=" + base + priorMark + "*)(?=" + mark + "))"
	boundary := "(?:" + left + "(?!" + right + ")|(?<!" + w + ")(?<!" + base + priorMark + "+)" + right + ")"
	if negative {
		return "(?!" + boundary + ")"
	}
	return boundary
}

func (p *patternParser) class() (runeSet, error) {
	if p.take() != '[' {
		panic("class parser position")
	}
	negative := false
	if p.peek() == '^' {
		p.take()
		negative = true
	}
	first := true
	result, err := p.classUnion(&first)
	emptyLeft := first
	if err != nil {
		return nil, err
	}
	for p.peek() == '&' && p.index+1 < len(p.input) && p.input[p.index+1] == '&' {
		p.index += 2
		if p.peek() == ']' {
			break
		}
		first = false
		other, err := p.classUnion(&first)
		if err != nil {
			return nil, err
		}
		if emptyLeft {
			result = other
			emptyLeft = false
		} else {
			result = intersect(result, other)
		}
	}
	if p.take() != ']' {
		return nil, fmt.Errorf("unclosed Java character class")
	}
	if negative {
		if !p.flags.canonical {
			p.codePointSearch = true
		}
		result = complement(result)
	}
	return result, nil
}
func (p *patternParser) classUnion(first *bool) (runeSet, error) {
	var result runeSet
	for p.peek() >= 0 {
		if p.peek() == ']' && !*first {
			break
		}
		if p.peek() == '&' && p.index+1 < len(p.input) && p.input[p.index+1] == '&' {
			break
		}
		*first = false
		var atom patternAtom
		switch p.take() {
		case '[':
			p.index--
			nested, err := p.class()
			if err != nil {
				return nil, err
			}
			result = union(result, nested)
			continue
		case '\\':
			var err error
			atom, err = p.escape(true)
			if err != nil {
				return nil, err
			}
		default:
			cp := p.input[p.index-1]
			atom = literalAtom(cp)
		}
		if atom.literal == nil {
			// Set escapes already hold an emitted normalized character class.
			if !atom.isSet {
				return nil, fmt.Errorf("invalid Java class atom")
			}
			result = union(result, atom.set)
			continue
		}
		lo := *atom.literal
		if p.peek() == '-' {
			saved := p.index
			p.take()
			next := p.peek()
			if next != ']' && next != '[' && next >= 0 {
				var end patternAtom
				var err error
				if p.take() == '\\' {
					end, err = p.escape(true)
				} else {
					cp := p.input[p.index-1]
					end = literalAtom(cp)
				}
				if err != nil || end.literal == nil || *end.literal < lo {
					return nil, fmt.Errorf("invalid Java character range")
				}
				hi := *end.literal
				if !p.flags.canonical && (p.flags.insensitive || hi > 0xffff || hi >= 0xd800 && lo <= 0xdfff) {
					p.codePointSearch = true
				}
				result = union(result, foldRange(lo, hi, p.flags))
				continue
			}
			p.index = saved
		}
		// Pattern.bitsOrSingle stores most Latin-1 characters in its BMP
		// bitset. These case-folding exceptions are routed through single().
		if !p.flags.canonical && (lo >= 256 || strings.ContainsRune("ÿµIiSsKkÅå", lo)) && javaGeneralSingle(lo, p.flags) {
			p.codePointSearch = true
		}
		result = union(result, foldLiteral(lo, p.flags, false))
	}
	return result, nil
}
