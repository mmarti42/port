package policyevaluator

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

// SimpleDateFormat.parse accepts variable-width decimal components and stops
// at the end of the matched pattern. Atlas' trailing Z is a literal.
var tagDatePatterns = []*regexp.Regexp{
	regexp.MustCompile("^([0-9]+)-([0-9]+)-([0-9]+)T([0-9]+):([0-9]+):([0-9]+)[.]([0-9]+)Z"),
	regexp.MustCompile("^([0-9]+)/([0-9]+)/([0-9]+)"),
}

func parseTagDate(value string) (time.Time, bool) {
	for _, pattern := range tagDatePatterns {
		match := pattern.FindStringSubmatch(value)
		if match == nil {
			continue
		}
		var values [7]int
		for i, text := range match[1:] {
			n, err := strconv.Atoi(text)
			if err != nil || n > 999999 {
				return time.Time{}, false
			}
			values[i] = n
		}
		y, m, d, h, min, sec, ms := values[0], time.Month(values[1]), values[2], values[3], values[4], values[5], values[6]
		at := time.Date(y, m, d, h, min, sec, ms*1000000, time.Local)
		if y == 0 || at.Year() != y || at.Month() != m || at.Day() != d || at.Hour() != h || at.Minute() != min || at.Second() != sec || ms > 999 {
			return time.Time{}, false
		}
		// StringUtil.getUTCDateForLocalDate subtracts the local offset at
		// evaluation time (including the current daylight-saving offset).
		_, offset := time.Now().In(time.Local).Zone()
		return at.Add(-time.Duration(offset) * time.Second), true
	}
	return time.Time{}, false
}

func bindTagMethods(c *scriptContext, r model.AccessRequest) {
	attribute := func(call goja.FunctionCall) (string, bool) {
		var tag *model.TagForEval
		var name string
		switch len(call.Arguments) {
		case 1:
			tag = r.CurrentTag
			name = call.Argument(0).String()
		case 2:
			kind := call.Argument(0).String()
			name = call.Argument(1).String()
			for i := range r.Tags {
				if r.Tags[i].Type == kind && len(r.Tags[i].Attributes) > 0 {
					tag = &r.Tags[i]
					break
				}
			}
		default:
			panic(c.vm.NewTypeError("expected an attribute name, optionally preceded by a tag type"))
		}
		if tag == nil || strings.TrimSpace(name) == "" {
			return "", false
		}
		value, found := tag.Attributes[name]
		return value, found
	}
	c.methods["getAttributeValue"] = c.vm.ToValue(func(call goja.FunctionCall) goja.Value {
		if v, ok := attribute(call); ok {
			return c.vm.ToValue(v)
		}
		return goja.Null()
	})
	accessed := func(after bool) func(goja.FunctionCall) goja.Value {
		return func(call goja.FunctionCall) goja.Value {
			text, _ := attribute(call)
			expires, ok := parseTagDate(text)
			at := time.Now()
			if r.AccessTime != nil {
				at = r.AccessTime.Time
			}
			at = at.Truncate(time.Millisecond)
			if after {
				return c.vm.ToValue(!ok || !at.Before(expires))
			}
			return c.vm.ToValue(ok && !at.After(expires))
		}
	}
	c.methods["isAccessedAfter"] = c.vm.ToValue(accessed(true))
	c.methods["isAccessedBefore"] = c.vm.ToValue(accessed(false))
}
