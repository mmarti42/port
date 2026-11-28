// Package validityschedule ports RangerValidityScheduleValidator and RangerValidityScheduleEvaluator.
package validityschedule

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode"
)

const layout = "2006/01/02 15:04:05"

// Ranger's Gson accepts both quoted field expressions and JSON integers.
type expression string

func (e *expression) UnmarshalJSON(raw []byte) error {
	var s string
	if len(raw) > 0 && raw[0] == '"' {
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
	} else if string(raw) != "null" {
		if _, err := strconv.ParseInt(string(raw), 10, 32); err != nil {
			return fmt.Errorf("invalid schedule field: %s", raw)
		}
		s = string(raw)
	}
	*e = expression(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s))
	return nil
}

type interval struct{ Days, Hours, Minutes int32 }
type inputRecurrence struct {
	Schedule *struct{ Minute, Hour, DayOfMonth, DayOfWeek, Month, Year expression }
	Interval *interval
}
type schedule struct {
	StartTime, EndTime, TimeZone string
	Recurrences                  []inputRecurrence
}

type field int

const (
	minute field = iota
	hour
	dayOfMonth
	dayOfWeek
	month
	year
)

type span struct{ lo, hi int }

var bounds = [...]span{{0, 59}, {0, 23}, {1, 31}, {1, 7}, {1, 12}, {2017, 2100}}
var fieldNames = [...]string{"minute", "hour", "dayOfMonth", "dayOfWeek", "month", "year"}

// Compile validates a schedule and builds its reusable evaluator. The local
// zone corresponds to the plugin JVM's default calendar zone. The reference
// time supplies the validator's lower bound when startTime is missing.
func Compile(raw json.RawMessage, local *time.Location, reference time.Time) (*Evaluator, []error) {
	var in schedule
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, []error{err}
	}
	if in.StartTime == "" && in.EndTime == "" && len(in.Recurrences) == 0 {
		return nil, []error{fmt.Errorf("empty validity schedule")}
	}
	var failures []error
	parse := func(s string) time.Time {
		if s == "" {
			return time.Time{}
		}
		wall, err := time.Parse(layout, s)
		if err != nil {
			failures = append(failures, err)
			return time.Time{}
		}
		t := wallTime(wall.Year(), wall.Month(), wall.Day(), wall.Hour(), wall.Minute(), local).Add(time.Duration(wall.Second()) * time.Second)
		if t.Format(layout) != s {
			failures = append(failures, fmt.Errorf("nonexistent local validity time %q", s))
		}
		return t
	}
	start, end := parse(in.StartTime), parse(in.EndTime)
	if len(failures) > 0 {
		return nil, failures
	}
	minDate := start
	if minDate.IsZero() {
		minDate = reference.In(local)
	}
	if !end.IsZero() && !minDate.Before(end) {
		failures = append(failures, fmt.Errorf("endTime must be later than startTime"))
	}
	target, err := loadZone(in.TimeZone)
	if err != nil {
		failures = append(failures, err)
	}
	maxYear := 292278994 // Gregorian year of new Date(Long.MAX_VALUE) in Java
	if !end.IsZero() {
		maxYear = end.Year()
	}
	out := &Evaluator{local: local}
	for _, spec := range in.Recurrences {
		if spec.Schedule == nil || spec.Interval == nil {
			failures = append(failures, fmt.Errorf("missing recurrence schedule or interval"))
			continue
		}
		i := *spec.Interval
		if i.Days < 0 || i.Hours < 0 || i.Hours > 23 || i.Minutes < 0 || i.Minutes > 59 || (i == interval{}) {
			failures = append(failures, fmt.Errorf("invalid recurrence interval"))
		}
		fields := spec.Schedule
		if fields.DayOfMonth == "" && fields.DayOfWeek == "" {
			failures = append(failures, fmt.Errorf("empty dayOfMonth and dayOfWeek"))
		}
		if len(failures) != 0 {
			continue
		}
		r := recurrence{interval: i}
		for j, value := range [...]expression{fields.Minute, fields.Hour, fields.DayOfMonth, fields.DayOfWeek, fields.Month, fields.Year} {
			f := field(j)
			values, errs := parseField(f, string(value), bounds[f])
			if f == year && len(errs) == 0 {
				_, errs = parseField(f, string(value), span{minDate.Year(), maxYear})
			}
			r.fields[f] = values
			failures = append(failures, errs...)
		}
		out.recurrences = append(out.recurrences, r)
	}
	if len(failures) > 0 {
		return nil, failures
	}
	out.start, out.end = adjust(start, target), adjust(end, target)
	return out, nil
}

// Ranger excludes these legacy timezone aliases even when the JVM knows them.
func loadZone(name string) (*time.Location, error) {
	if strings.TrimSpace(name) == "" {
		return time.UTC, nil
	}
	if strings.HasPrefix(name, "SystemV/") || slices.Contains(strings.Fields("JST IST BET ACT AET AGT VST CNT NET PLT CST SST CTT PNT BST MIT ART AST PRT PST IET NST EAT ECT CAT Local"), name) {
		return nil, fmt.Errorf("invalid timeZone %q", name)
	}
	return time.LoadLocation(name)
}

func adjust(t time.Time, target *time.Location) time.Time {
	if !t.IsZero() && t.UnixMilli() == 0 {
		return time.Time{}
	}
	if t.IsZero() || t.UnixMilli() <= 0 {
		return t
	}
	_, from := t.Zone()
	_, to := t.In(target).Zone()
	return t.Add(time.Duration(from-to) * time.Second)
}

func parseField(f field, value string, b span) ([]span, []error) {
	var failures []error
	fail := func(s string) { failures = append(failures, fmt.Errorf("%s: %s", fieldNames[f], s)) }
	if value == "" {
		if f != dayOfMonth && f != dayOfWeek {
			fail("missing expression")
		}
		return nil, failures
	}
	allowed := "0123456789,"
	if f != minute {
		allowed += "*-"
	}
	for _, r := range value {
		if !strings.ContainsRune(allowed, r) {
			fail("invalid characters")
			return nil, failures
		}
	}
	wildcard := false
	var values, ranges []span
	for _, token := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' }) {
		parts := strings.FieldsFunc(token, func(r rune) bool { return r == '-' })
		if strings.HasPrefix(token, "-") || strings.HasSuffix(token, "-") || len(parts) > 2 {
			fail("invalid range")
			continue
		}
		read := func(part string, def int) (int, bool) {
			if part == "*" {
				wildcard = true
				return def, true
			}
			n, err := strconv.Atoi(part)
			if err != nil {
				fail("invalid number")
				return 0, false
			}
			return n, true
		}
		lo, ok := read(parts[0], b.lo)
		if !ok {
			continue
		}
		if len(parts) == 1 {
			if parts[0] == "*" {
				continue
			}
			if lo < b.lo || lo > b.hi {
				fail("value outside valid range")
			} else {
				values = append(values, span{lo, lo})
			}
			continue
		}
		hi, ok := read(parts[1], b.hi)
		if !ok {
			continue
		}
		if f == year {
			if lo < b.lo && hi > b.hi {
				fail("year range spans both bounds")
			}
		} else {
			if lo < b.lo || lo > b.hi {
				fail("lower bound out of range")
			}
			if hi < b.lo || hi > b.hi {
				fail("upper bound out of range")
			}
		}
		if len(failures) != 0 {
			continue
		}
		if lo >= hi {
			fail("empty or reversed range")
			continue
		}
		duplicate := slices.ContainsFunc(ranges, func(r span) bool { return r.lo == lo || r.hi == hi })
		if duplicate {
			fail("duplicate range")
			continue
		}
		ranges = append(ranges, span{lo, hi})
	}
	for i, a := range ranges {
		for _, b := range ranges[i+1:] {
			if a.hi > b.lo && b.hi > a.lo {
				fail("overlapping ranges")
			}
		}
	}
	if wildcard {
		return []span{bounds[f]}, failures
	}
	return append(values, ranges...), failures
}
