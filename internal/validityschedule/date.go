package validityschedule

import (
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
		number, rest, ok := CalendarNumber(s, limit)
		if !ok || number < 0 || number > limit {
			return time.Time{}, false
		}
		fields[i] = number
		s = rest
	}
	if fields[0] == 0 || fields[1] == 0 || fields[2] == 0 {
		return time.Time{}, false
	}
	return LocalCalendarTime(fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], 0, local)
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
