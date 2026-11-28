package policyevaluator

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

var rangeDate = regexp.MustCompile("^ *(-?[0-9]+)/(-?[0-9]+)/(-?[0-9]+)(?: +(-?[0-9]+):(-?[0-9]+)(?::(-?[0-9]+))?)?")
var gmtOffset = regexp.MustCompile("(?i)^GMT([+-])([0-9]{1,2})(?::?([0-9]{2}))?$")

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
	if strings.TrimSpace(zone) != "" {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			loc = time.UTC
			if match := gmtOffset.FindStringSubmatch(zone); match != nil {
				hr, _ := strconv.Atoi(match[2])
				min, _ := strconv.Atoi(match[3])
				if hr <= 23 && min < 60 {
					offset := hr*3600 + min*60
					if match[1] == "-" {
						offset = -offset
					}
					loc = time.FixedZone(zone, offset)
				}
			}
		}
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
