package validityschedule

import "time"

type Evaluator struct {
	start, end  time.Time
	local       *time.Location
	recurrences []recurrence
}
type recurrence struct {
	fields   [6][]span
	interval interval
}

// Applicable tests inclusive absolute bounds followed by the union of recurrences.
func (e *Evaluator) Applicable(at time.Time) bool {
	at = at.Truncate(time.Millisecond)
	if !e.start.IsZero() && at.Before(e.start) || !e.end.IsZero() && at.After(e.end) {
		return false
	}
	if len(e.recurrences) == 0 {
		return true
	}
	now := at.In(e.local)
	for _, r := range e.recurrences {
		// The Java interval calculation is a signed 32-bit minute count.
		if (r.interval.Days*24+r.interval.Hours)*60+r.interval.Minutes <= 0 {
			return true
		}
		start, ok := r.closestPastEpoch(now)
		if !ok {
			continue
		}
		end := start.Add(time.Hour*time.Duration(r.interval.Hours) + time.Minute*time.Duration(r.interval.Minutes))
		end = addCalendarDays(end, int(r.interval.Days))
		if !now.Before(start) && !now.After(end) {
			return true
		}
	}
	return false
}

// GregorianCalendar.add(DAY_OF_MONTH) first advances whole days using the
// original offset. It compensates for an offset change only if the adjusted
// local date is still the requested one. Adding zero preserves the instant
// even during a repeated hour.
func addCalendarDays(t time.Time, days int) time.Time {
	if days == 0 {
		return t
	}
	advanced := t.UTC().AddDate(0, 0, days).In(t.Location())
	_, before := t.Zone()
	_, after := advanced.Zone()
	if before == after {
		return advanced
	}
	adjusted := advanced.Add(time.Duration(before-after) * time.Second)
	y, m, d := t.Date()
	target := time.Date(y, m, d+days, 0, 0, 0, 0, time.UTC)
	if adjusted.Year() == target.Year() && adjusted.YearDay() == target.YearDay() {
		return adjusted
	}
	return advanced
}

// previous mirrors getPastFieldValueWithBorrow, including the wrap into a
// shorter previous month and Java Calendar's one-based Sunday weekday.
func (r *recurrence) previous(f field, value int, borrow bool, wrap int) (int, bool, bool) {
	if borrow {
		value--
	}
	b := bounds[f]
	if len(r.fields[f]) == 0 {
		if value < b.lo {
			value = wrap
		}
		return value, false, true
	}
	wrapped := false
	for n := b.lo; n <= b.hi; n++ {
		if value < b.lo {
			value = wrap
			wrapped = true
		}
		for _, s := range r.fields[f] {
			if value >= s.lo && value <= s.hi {
				return value, wrapped, true
			}
		}
		value--
	}
	return 0, false, false
}

func (r *recurrence) closestPastEpoch(now time.Time) (time.Time, bool) {
	minuteValue, b, ok := r.previous(minute, now.Minute(), false, bounds[minute].hi)
	if !ok {
		return time.Time{}, false
	}
	h, prevDay, ok := r.previous(hour, now.Hour(), b, bounds[hour].hi)
	if !ok {
		return time.Time{}, false
	}
	var dom, dow time.Time
	if len(r.fields[dayOfMonth]) > 0 {
		base := now
		if prevDay && base.Day() == 1 {
			base = addCalendarDays(base, -1)
		}
		// A month lacking the requested calendar day (29-31) can require
		// one more monthly borrow before a match is found.
		for attempt := 0; attempt < 13; attempt++ {
			y, m, d := base.Date()
			prevMonthEnd := time.Date(y, m, 0, 12, 0, 0, 0, base.Location()).Day()
			day, borrow, found := r.previous(dayOfMonth, d, false, prevMonthEnd)
			if found {
				if borrow {
					m--
				}
				dom = r.fillCalendar(wallTime(y, m, day, h, minuteValue, base.Location()))
				break
			}
			base = wallTime(y, m-1, min(d, prevMonthEnd), h, minuteValue, base.Location())
		}
	}
	if len(r.fields[dayOfWeek]) > 0 {
		current := int(now.Weekday()) + 1
		day, borrow, found := r.previous(dayOfWeek, current, prevDay, bounds[dayOfWeek].hi)
		if found {
			back := 0
			if prevDay {
				back = 1
			}
			if borrow && current-day != back {
				back = 7 + current - day
			} else {
				back = current - day
			}
			y, m, d := now.Date()
			// Ranger sets the clock on the current date before moving to the
			// selected weekday. The clock may already be in a spring gap.
			today := wallTime(y, m, d, h, minuteValue, now.Location())
			dow = r.fillCalendar(addCalendarDays(today, -back))
		}
	}
	if dow.After(dom) {
		dom = dow
	}
	return dom, !dom.IsZero()
}

func (r *recurrence) fillCalendar(candidate time.Time) time.Time {
	m, borrow, ok := r.previous(month, int(candidate.Month()), false, bounds[month].hi)
	if !ok {
		return time.Time{}
	}
	y, _, ok := r.previous(year, candidate.Year(), borrow, bounds[year].hi)
	if !ok {
		return time.Time{}
	}
	return wallTime(y, time.Month(m), candidate.Day(), candidate.Hour(), candidate.Minute(), candidate.Location())
}

// GregorianCalendar resolves a repeated local time to its later occurrence and
// moves a nonexistent spring-forward time ahead by the gap.
func wallTime(y int, m time.Month, d, h, minute int, zone *time.Location) time.Time {
	wall := time.Date(y, m, d, h, minute, 0, 0, time.UTC)
	local := time.Date(y, m, d, h, minute, 0, 0, zone)
	_, before := local.Add(-36 * time.Hour).Zone()
	_, after := local.Add(36 * time.Hour).Zone()
	if before == after {
		return local
	}
	fromBefore := wall.Add(-time.Duration(before) * time.Second).In(zone)
	fromAfter := wall.Add(-time.Duration(after) * time.Second).In(zone)
	same := func(t time.Time) bool {
		yy, mm, dd := t.Date()
		return yy == wall.Year() && mm == wall.Month() && dd == wall.Day() && t.Hour() == wall.Hour() && t.Minute() == wall.Minute()
	}
	if same(fromBefore) != same(fromAfter) {
		if same(fromBefore) {
			return fromBefore
		}
		return fromAfter
	}
	if fromBefore.After(fromAfter) {
		return fromBefore
	}
	return fromAfter
}
