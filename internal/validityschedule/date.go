package validityschedule

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Ranger validates with a non-lenient SimpleDateFormat("yyyy/MM/dd HH:mm:ss").
// Its numeric fields have variable width; DateFormat.parse(String) consumes
// a prefix. The literal space between date and time is still required.
func parseDate(s string, local *time.Location) (time.Time, bool) {
	var fields [6]int
	const separators = "// ::"
	for i, limit := range [...]int{9999, 12, 31, 23, 59, 59} {
		if i > 0 {
			if len(s) == 0 || s[0] != separators[i-1] {
				return time.Time{}, false
			}
			s = s[1:]
		}
		s = strings.TrimLeft(s, " \t")
		var negative bool
		s, negative = strings.CutPrefix(s, "-")
		rest := s
		for len(rest) > 0 {
			r, width := utf8.DecodeRuneInString(rest)
			digit := decimalDigit(r)
			if digit < 0 {
				break
			}
			fields[i] = fields[i]*10 + digit
			if fields[i] > limit {
				return time.Time{}, false
			}
			rest = rest[width:]
		}
		if len(s) == len(rest) || negative && fields[i] != 0 {
			return time.Time{}, false
		}
		s = rest
	}
	y, m, d := fields[0], time.Month(fields[1]), fields[2]
	if y == 0 || m == 0 || d == 0 {
		return time.Time{}, false
	}
	t := wallTime(y, m, d, fields[3], fields[4], local).Add(time.Duration(fields[5]) * time.Second)
	// Both civil dates outside the calendar and times skipped by a timezone
	// transition normalize to a different local time in time.Date.
	ok := t.Year() == y && t.Month() == m && t.Day() == d && t.Hour() == fields[3] && t.Minute() == fields[4] && t.Second() == fields[5]
	return t, ok
}

// DecimalFormat reads Character.digit(char, 10) one UTF-16 unit at a time.
func decimalDigit(r rune) int {
	if r < utf8.RuneSelf {
		if r >= '0' && r <= '9' {
			return int(r - '0')
		}
		return -1
	}
	for _, block := range unicode.Digit.R16 {
		if r < rune(block.Lo) {
			break
		}
		if r <= rune(block.Hi) {
			offset := r - rune(block.Lo)
			if offset%rune(block.Stride) == 0 {
				return int(offset/rune(block.Stride)) % 10
			}
		}
	}
	return -1
}
