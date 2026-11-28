package validityschedule

import (
	"strings"
	"time"
	"unicode/utf8"
)

// CalendarNumber consumes a numeric SimpleDateFormat field. DecimalFormat
// reads Java chars, so supplementary decimal digits do not start a number.
// An oversized field is consumed in full and returned as ±(limit+1).
func CalendarNumber(s string, limit int) (int, string, bool) {
	s = strings.TrimLeft(s, " \t")
	s, negative := strings.CutPrefix(s, "-")
	start := s
	number := 0
	for len(s) > 0 {
		r, width := utf8.DecodeRuneInString(s)
		digit := decimalDigit(r)
		if digit < 0 {
			break
		}
		if number <= limit {
			number = min(number*10+digit, limit+1)
		}
		s = s[width:]
	}
	if negative {
		number = -number
	}
	return number, s, len(start) != len(s)
}

// LocalCalendarTime normalizes civil fields before selecting the compatible
// GregorianCalendar instant in a gap or overlap. The bool reports whether
// strict parsing would accept the same fields.
func LocalCalendarTime(y, m, d, h, minute, sec, ms int, zone *time.Location) (time.Time, bool) {
	civil := time.Date(y, time.Month(m), d, h, minute, sec+ms/1000, (ms%1000)*int(time.Millisecond), time.UTC)
	t := wallTime(civil.Year(), civil.Month(), civil.Day(), civil.Hour(), civil.Minute(), zone).
		Add(time.Duration(civil.Second())*time.Second + time.Duration(civil.Nanosecond()))
	valid := y > 0 && t.Year() == y && int(t.Month()) == m && t.Day() == d &&
		t.Hour() == h && t.Minute() == minute && t.Second() == sec && t.Nanosecond()/int(time.Millisecond) == ms
	return t, valid
}
