package policyevaluator

import (
	"strings"
	"time"

	"github.com/mmarti42/port/internal/validityschedule"
)

type calendarParseStatus uint8

const (
	calendarMismatch calendarParseStatus = iota
	calendarOutsideLimit
	calendarParsed
)

// The numeric layouts used by Ranger's range and tag readers. Each
// field permits a variable width. Like DateFormat.parse(String), a completed
// format consumes a prefix. Punctuation and the literal space are exact.
func scriptCalendarDate(text, layout string, limit int, lenient bool) (time.Time, calendarParseStatus) {
	var fields [7]int
	oversized := false
	for i := 0; i < len(layout); i++ {
		token := layout[i]
		field := strings.IndexByte("YMDhmsf", token)
		if field < 0 {
			if len(text) == 0 || text[0] != token {
				return time.Time{}, calendarMismatch
			}
			text = text[1:]
			continue
		}
		n, rest, ok := validityschedule.CalendarNumber(text, limit)
		if !ok {
			return time.Time{}, calendarMismatch
		}
		oversized = oversized || n > limit || n < -limit
		fields[field] = n
		text = rest
	}
	if oversized {
		return time.Time{}, calendarOutsideLimit
	}
	if !lenient && fields[0] <= 1900 {
		at, valid := historicalTagDate(fields, time.Local)
		if !valid {
			return time.Time{}, calendarMismatch
		}
		return at, calendarParsed
	}
	at, valid := validityschedule.LocalCalendarTime(fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6], time.Local)
	if !lenient && !valid {
		return time.Time{}, calendarMismatch
	}
	return at, calendarParsed
}
