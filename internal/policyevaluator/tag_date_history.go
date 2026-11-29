package policyevaluator

import (
	"time"

	"github.com/mmarti42/port/internal/tzdb"
	"github.com/mmarti42/port/internal/validityschedule"
)

// GregorianCalendar uses the Julian calendar through 4 October 1582.
// Its next day is Gregorian 15 October, even for SimpleDateFormat in strict mode.
func historicalTagDate(fields [7]int, zone *time.Location) (time.Time, bool) {
	year, month, day := fields[0], fields[1], fields[2]
	if year < 1 || month < 1 || month > 12 || day < 1 || fields[3] < 0 || fields[3] > 23 ||
		fields[4] < 0 || fields[4] > 59 || fields[5] < 0 || fields[5] > 59 || fields[6] < 0 || fields[6] > 999 {
		return time.Time{}, false
	}
	if year == 1582 && month == 10 && day >= 5 && day <= 14 {
		return time.Time{}, false
	}
	julian := year < 1582 || year == 1582 && (month < 10 || month == 10 && day <= 4)
	last := time.Date(year, time.Month(month)+1, 0, 0, 0, 0, 0, time.UTC).Day()
	if julian && month == 2 && year%4 == 0 {
		last = 29
	}
	if day > last {
		return time.Time{}, false
	}
	wall := time.Date(year, time.Month(month), day, fields[3], fields[4], fields[5], fields[6]*int(time.Millisecond), time.UTC)
	if julian {
		// The difference advances after February in Julian century leap years.
		y := year
		if month <= 2 {
			y--
		}
		wall = wall.AddDate(0, 0, y/100-y/400-2)
	}
	// OpenJDK ZoneInfoFile's transition table starts at 1900-01-01 UTC.
	// Before its first transition ZoneInfo uses its raw offset. Go's location
	// instead retains the historical local mean time from IANA.
	cut := time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)
	if profile, known := tzdb.HistoricalZone(zone); known {
		instant := wall.Add(-time.Duration(profile.RawOffset) * time.Second)
		if profile.Fixed {
			return instant, true
		}
		_, firstOffset := cut.In(zone).Zone()
		if wall.Before(cut.Add(time.Duration(firstOffset) * time.Second)) {
			// Strict Calendar rejects wall times skipped at the first transition.
			return instant, instant.Before(cut)
		}
	}
	return validityschedule.LocalCalendarTime(wall.Year(), int(wall.Month()), wall.Day(), wall.Hour(), wall.Minute(), wall.Second(), fields[6], zone)
}
