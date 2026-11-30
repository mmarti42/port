package policyevaluator

import (
	"strings"
	"time"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

// SimpleDateFormat.parse accepts variable-width decimal components and stops
// at the end of the matched pattern. Atlas' trailing Z is a literal.
func parseTagDate(value string) (time.Time, bool) {
	for _, layout := range [...]string{"Y/M/D", "Y-M-DTh:m:s.fZ"} {
		at, status := scriptCalendarDate(value, layout, 999999, false)
		if status != calendarParsed {
			continue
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
