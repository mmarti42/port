package requestprocessor

import (
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/mmarti42/port/internal/jtext"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"golang.org/x/text/unicode/norm"
)

var principalCaseSets = sync.OnceValue(func() *caseSets {
	return &caseSets{
		unassigned: mustSet("p:Cn"),
		letter:     union(mustSet("p:L"), mustSet("p:Mc")),
		number:     mustSet("p:N"),
		mark:       union(mustSet("p:Mn"), mustSet("p:Me")),
		format:     mustSet("p:Cf"),
		joinWord:   union(mustSet("p:Pd"), mustSet("p:Pc")),
		cased: union(mustSet("p:LC"), span(0x2b0, 0x2b8), span(0x2c0, 0x2c1), span(0x2e0, 0x2e4),
			span(0x345, 0x345), span(0x37a, 0x37a), span(0x1d2c, 0x1d61), span(0x2160, 0x217f), span(0x24b6, 0x24e9)),
	}
})

type caseSets struct {
	unassigned, letter, number, mark, format, joinWord, cased runeSet
}

type NameCaseLocale uint8

const (
	rootCase NameCaseLocale = iota
	turkicCase
	lithuanianCase
)

// ParseNameCaseLocale selects the JVM default language used for principal casing.
func ParseNameCaseLocale(value string) (NameCaseLocale, error) {
	if value == "" || strings.EqualFold(value, "root") {
		return rootCase, nil
	}
	tag, err := language.Parse(value)
	if err == nil {
		base, _, _ := tag.Raw()
		switch base.String() {
		case "und", "en":
			return rootCase, nil
		case "tr", "az":
			return turkicCase, nil
		case "lt":
			return lithuanianCase, nil
		}
	}
	return rootCase, fmt.Errorf("unsupported name case locale %q (supported languages: root, en, tr, az, lt)", value)
}

func javaNameCase(value string, upper bool) string {
	return rootCase.mapName(value, upper)
}

func (locale NameCaseLocale) mapName(value string, upper bool) string {
	if jtext.HasUnpaired(value) {
		// A surrogate code unit is uncased and a word boundary for JDK17.
		var b strings.Builder
		start := 0
		for i := 0; i < len(value); {
			cp, n := jtext.CodePoint(value[i:])
			if cp >= 0xd800 && cp <= 0xdfff {
				b.WriteString(locale.mapScalarName(value[start:i], upper, start != 0))
				b.WriteString(value[i : i+n])
				start = i + n
			}
			i += n
		}
		b.WriteString(locale.mapScalarName(value[start:], upper, start != 0))
		return b.String()
	}
	return locale.mapScalarName(value, upper, false)
}

func (locale NameCaseLocale) mapScalarName(value string, upper, seenSurrogate bool) string {
	ascii := true
	for i := 0; i < len(value); i++ {
		if value[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii && (locale != turkicCase || !strings.ContainsAny(value, "Ii")) {
		if upper {
			return strings.ToUpper(value)
		}
		return strings.ToLower(value)
	}
	tables := principalCaseSets()
	caser := cases.Lower(language.Und)
	if upper {
		caser = cases.Upper(language.Und)
	}
	var finals map[int]bool
	if !upper && strings.ContainsRune(value, 'Σ') {
		finals = finalSigmaPositions(value, tables)
	}
	var mapped strings.Builder
	// StringUTF16.toUpperCase copies the unchanged BMP prefix before applying
	// locale rules. This can preserve a dot after superscript i or subscript i,
	// which are soft-dotted but unchanged by uppercase. A surrogate ends the prefix.
	skipPrefix := locale == lithuanianCase && upper && !seenSurrogate
	for at, cp := range value {
		if skipPrefix {
			if cp <= 0xffff && (tables.unassigned.contains(cp) || caser.String(string(cp)) == string(cp)) {
				mapped.WriteRune(cp)
				continue
			}
			skipPrefix = false
		}
		if locale != rootCase {
			if replacement, ok := locale.specialCase(cp, upper, value, at, tables); ok {
				mapped.WriteString(replacement)
				continue
			}
		}
		switch {
		case tables.unassigned.contains(cp):
			mapped.WriteRune(cp)
		case !upper && cp == 'Σ':
			if finals[at] {
				mapped.WriteRune('ς')
			} else {
				mapped.WriteRune('σ')
			}
		default:
			mapped.WriteString(caser.String(string(cp)))
		}
	}
	return mapped.String()
}

// JDK 17 ConditionalSpecialCasing examines combining classes in the original
// name. Class 0 or 230 terminates a scan, including an intervening above accent.
func combiningClass(cp rune, tables *caseSets) uint8 {
	if cp < 0x300 || tables.unassigned.contains(cp) {
		return 0
	}
	return norm.NFD.PropertiesString(string(cp)).CCC()
}

func (locale NameCaseLocale) specialCase(cp rune, upper bool, value string, at int, tables *caseSets) (string, bool) {
	if locale == turkicCase {
		switch {
		case upper && cp == 'i':
			return "İ", true
		case !upper && cp == 'İ':
			return "i", true
		case !upper && cp == 'I':
			if nextCombiningBoundary(value[at+1:], tables) == '\u0307' {
				return "i", true
			}
			return "ı", true
		case !upper && cp == '\u0307' && previousCombiningBoundary(value[:at], tables) == 'I':
			return "", true
		}
	} else if !upper {
		switch cp {
		case 'Ì':
			return "i\u0307\u0300", true
		case 'Í':
			return "i\u0307\u0301", true
		case 'Ĩ':
			return "i\u0307\u0303", true
		case 'I', 'J', 'Į':
			next := nextCombiningBoundary(value[at+utf8.RuneLen(cp):], tables)
			if combiningClass(next, tables) == 230 {
				return strings.ToLower(string(cp)) + "\u0307", true
			}
		}
	} else if cp == '\u0307' && jdkSoftDotted(previousCombiningBoundary(value[:at], tables)) {
		return "", true
	}
	return "", false
}

func jdkSoftDotted(cp rune) bool {
	switch cp {
	case 'i', 'j', 'į', 0x268, 0x456, 0x458, 0x1d62, 0x1e2d, 0x1ecb, 0x2071:
		return true
	}
	return false
}

func nextCombiningBoundary(s string, tables *caseSets) rune {
	for _, cp := range s {
		if c := combiningClass(cp, tables); c == 0 || c == 230 {
			return cp
		}
	}
	return 0
}

func previousCombiningBoundary(s string, tables *caseSets) rune {
	for len(s) > 0 {
		cp, size := utf8.DecodeLastRuneInString(s)
		if c := combiningClass(cp, tables); c == 0 || c == 230 {
			return cp
		}
		s = s[:len(s)-size]
	}
	return 0
}

type nameWordPart uint8

const (
	wordBreak nameWordPart = iota
	wordLetter
	wordNumber
	wordMiddle
	numberMiddle
	bothMiddle
	wordEnding
)

type caseToken struct {
	part nameWordPart
	at   int
}

func wordPart(cp rune, tables *caseSets) nameWordPart {
	switch {
	case cp == 0x0964 || cp == 0x0965:
		return wordEnding
	case cp == 0x3005 || cp >= 0x4e00 && cp <= 0x9fa5 || cp >= 0xf900 && cp <= 0xfa2d ||
		cp >= 0x3041 && cp <= 0x3094 || cp >= 0x3099 && cp <= 0x309e ||
		cp >= 0x30a1 && cp <= 0x30fe:
		return wordBreak
	case tables.letter.contains(cp):
		return wordLetter
	case tables.number.contains(cp):
		return wordNumber
	case cp == '"' || cp == '\'' || cp == '.':
		return bothMiddle
	case cp == ',' || cp == 0x66b:
		return numberMiddle
	case cp == 0xad || cp == 0x2027 || tables.joinWord.contains(cp):
		return wordMiddle
	default:
		return wordBreak
	}
}

func finalSigmaPositions(value string, tables *caseSets) map[int]bool {
	// Only words containing sigma matter. Enclosing marks extend a preceding
	// letter or number. Keep original offsets because U+0345 is itself cased.
	var tokens []caseToken
	for at, cp := range value {
		if cp != 0x00ad && tables.format.contains(cp) {
			continue
		}
		part := wordPart(cp, tables)
		if tables.mark.contains(cp) {
			if len(tokens) > 0 && (tokens[len(tokens)-1].part == wordLetter || tokens[len(tokens)-1].part == wordNumber) {
				continue
			}
			part = wordBreak
		}
		tokens = append(tokens, caseToken{part, at})
	}
	finals := make(map[int]bool)
	for i := 0; i < len(tokens); {
		start := i
		if tokens[i].part != wordLetter && tokens[i].part != wordNumber {
			i++
			continue
		}
		i++
		for i < len(tokens) {
			next := tokens[i].part
			if next == wordLetter || next == wordNumber {
				i++
				continue
			}
			prev := tokens[i-1].part
			if next == wordEnding && prev == wordLetter {
				i++
				if i < len(tokens) && tokens[i].part == wordNumber {
					i++
					continue
				}
				break
			}
			if i+1 == len(tokens) {
				break
			}
			after := tokens[i+1].part
			joinsLetters := prev == wordLetter && (next == wordMiddle || next == bothMiddle)
			joinsNumbers := prev == wordNumber && (next == numberMiddle || next == bothMiddle)
			if prev == after && (joinsLetters || joinsNumbers) {
				i += 2
				continue
			}
			break
		}
		begin, end := tokens[start].at, len(value)
		if i < len(tokens) {
			end = tokens[i].at
		}
		last, hasPrevious := -1, false
		// A final sigma needs a cased predecessor in its word with no cased
		// successor. JDK17 BreakIterator.isBoundary(offset) also reports a
		// boundary after a surrogate pair that starts beyond UTF-16 offset 0.
		for off, cp := range value[begin:end] {
			if tables.cased.contains(cp) {
				if cp == 'Σ' && hasPrevious {
					last = begin + off
				} else {
					last = -1
				}
				hasPrevious = true
			}
			if cp > 0xffff && begin+off > 0 {
				if last >= 0 {
					finals[last] = true
				}
				last, hasPrevious = -1, false
			}
		}
		if last >= 0 {
			finals[last] = true
		}
	}
	return finals
}
