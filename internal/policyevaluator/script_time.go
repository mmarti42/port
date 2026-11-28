package policyevaluator

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
)

var rangeDate = regexp.MustCompile("^ *(-?[0-9]+)/(-?[0-9]+)/(-?[0-9]+)(?: +(-?[0-9]+):(-?[0-9]+)(?::(-?[0-9]+))?)?")

// java.time.ZoneId.SHORT_IDS supplies the regional meanings of the legacy
// three-letter IDs accepted by java.util.TimeZone in the Ranger script API.
var shortTimeZones = map[string]string{
	"ACT": "Australia/Darwin", "AET": "Australia/Sydney", "AGT": "America/Argentina/Buenos_Aires",
	"ART": "Africa/Cairo", "AST": "America/Anchorage", "BET": "America/Sao_Paulo",
	"BST": "Asia/Dhaka", "CAT": "Africa/Harare", "CNT": "America/St_Johns",
	"CST": "America/Chicago", "CTT": "Asia/Shanghai", "EAT": "Africa/Addis_Ababa",
	"ECT": "Europe/Paris", "IET": "America/Indiana/Indianapolis", "IST": "Asia/Kolkata",
	"JST": "Asia/Tokyo", "MIT": "Pacific/Apia", "NET": "Asia/Yerevan", "NST": "Pacific/Auckland",
	"PLT": "Asia/Karachi", "PNT": "America/Phoenix", "PRT": "America/Puerto_Rico",
	"PST": "America/Los_Angeles", "SST": "Pacific/Guadalcanal", "VST": "Asia/Ho_Chi_Minh",
}

func scriptTimeZone(name string) *time.Location {
	switch name {
	case "EST":
		return time.FixedZone(name, -5*3600)
	case "MST":
		return time.FixedZone(name, -7*3600)
	case "HST":
		return time.FixedZone(name, -10*3600)
	case "Local":
		return time.UTC
	}
	if region, ok := shortTimeZones[name]; ok {
		name = region
	}
	if strings.HasPrefix(name, "GMT+") || strings.HasPrefix(name, "GMT-") {
		offset := name[4:]
		if offset == "" {
			return time.UTC
		}
		hours, minutes, colon := strings.Cut(offset, ":")
		if colon && (len(hours) > 2 || len(minutes) != 2) {
			return time.UTC
		}
		if !colon && len(offset) > 2 {
			hours, minutes = offset[:len(offset)-2], offset[len(offset)-2:]
		}
		// Prefixing zero also covers the JDK's accepted empty hour in GMT+:mm.
		h, errH := strconv.ParseUint("0"+hours, 10, 8)
		m, errM := strconv.ParseUint("0"+minutes, 10, 8)
		if errH != nil || errM != nil || h > 23 || m > 59 {
			return time.UTC
		}
		seconds := int(h)*3600 + int(m)*60
		if name[3] == '-' {
			seconds = -seconds
		}
		return time.FixedZone(name, seconds)
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return loc
}

// RangerTimeRangeChecker uses lenient SimpleDateFormat and adjusts offsets
// at the parsed instant. An unrecognized Java time-zone ID falls back to GMT.
func rangeBound(text, zone string) int64 {
	m := rangeDate.FindStringSubmatch(text)
	if m == nil {
		return -1
	}
	var n [6]int
	for i, v := range m[1:] {
		if v != "" {
			num, err := strconv.Atoi(v)
			if err != nil || num > 100000 || num < -100000 {
				return -1
			}
			n[i] = num
		}
	}
	at := time.Date(n[0], time.Month(n[1]), n[2], n[3], n[4], n[5], 0, time.Local)
	if !model.JavaBlank(zone) {
		loc := scriptTimeZone(zone)
		_, src := at.Zone()
		_, target := at.In(loc).Zone()
		at = at.Add(time.Duration(src-target) * time.Second)
	}
	return at.UnixMilli()
}

func inTimeRange(at time.Time, start, end, zone string) bool {
	from, to := rangeBound(start, zone), rangeBound(end, zone)
	now := at.UnixMilli()
	if to < 0 {
		return now > from
	}
	if from < 0 {
		return now < to
	}
	return now >= from && now < to
}
