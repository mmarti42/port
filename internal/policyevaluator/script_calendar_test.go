package policyevaluator

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

func calendarHost(t *testing.T, r model.AccessRequest) func(string, ...string) goja.Value {
	t.Helper()
	vm := goja.New()
	ctx := &scriptContext{vm: vm, methods: make(map[string]goja.Value)}
	bindRangerMacros(ctx, r, nil, nil, nil, nil, nil, func() {})
	bindScriptObjects(ctx, r, map[string]any{}, nil, nil, nil, func() {})
	bindTagMethods(ctx, r)
	return func(method string, fields ...string) goja.Value {
		fn, ok := goja.AssertFunction(ctx.methods[method])
		if !ok {
			t.Fatal(method)
		}
		args := make([]goja.Value, len(fields))
		for i, field := range fields {
			args[i] = vm.ToValue(field)
		}
		result, err := fn(goja.Undefined(), args...)
		if err != nil {
			t.Fatal(method, err)
		}
		return result
	}
}

func TestScriptCalendarAgainstRanger(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/requestscripts/date-calendar/fields.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Ranges, Adjust, Tags []string
		Expected             map[string]struct {
			Ranges [][4]int64
			Tags   [][4]*int64
		}
	}
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	old := time.Local
	defer func() { time.Local = old }()
	var ranges, tagDates, rangeMiss, tagMiss int
	for _, zone := range []string{"UTC", "America/New_York", "Europe/Berlin", "Australia/Lord_Howe"} {
		time.Local, err = time.LoadLocation(zone)
		if err != nil {
			t.Fatal(err)
		}
		rows := fixture.Expected[zone]
		if len(rows.Ranges) != len(fixture.Ranges)*len(fixture.Adjust) || len(rows.Tags) != len(fixture.Tags) {
			t.Fatal("missing JDK observations", zone)
		}
		at := &model.AccessTime{}
		rangeCall := calendarHost(t, model.AccessRequest{AccessTime: at})
		for i, field := range fixture.Ranges {
			for j, adjust := range fixture.Adjust {
				want := rows.Ranges[i*len(fixture.Adjust)+j]
				center := want[0]
				if center == -1 {
					center = 1801440000000
				}
				got := [4]int64{rangeBound(field, adjust)}
				for k := 0; k < 3; k++ {
					at.Time = time.UnixMilli(center + int64(k) - 1)
					if rangeCall("isAccessTimeAfter", field, adjust).ToBoolean() {
						got[k+1] |= 1
					}
					if rangeCall("isAccessTimeBefore", field, adjust).ToBoolean() {
						got[k+1] |= 2
					}
					if rangeCall("isAccessTimeBetween", field, "2030/1/1", adjust).ToBoolean() {
						got[k+1] |= 4
					}
					if rangeCall("isAccessTimeBetween", "2020/1/1", field, adjust).ToBoolean() {
						got[k+1] |= 8
					}
				}
				if got != want {
					rangeMiss++
					if rangeMiss <= 4 {
						t.Errorf("%s %q adjusted to %q: %v, Ranger %v", zone, field, adjust, got, want)
					}
				}
				ranges++
			}
		}
		for i, field := range fixture.Tags {
			tag := model.TagForEval{Type: "CALENDAR", Attributes: map[string]string{"until": field}}
			call := calendarHost(t, model.AccessRequest{AccessTime: at, CurrentTag: &tag, Tags: []model.TagForEval{tag}})
			want := rows.Tags[i]
			_, season := time.Now().In(time.Local).Zone()
			center := int64(1801440000000)
			if want[0] != nil {
				center = *want[0] - int64(season)*1000
			}
			valid := true
			for _, v := range []goja.Value{call("getAsDate", field), call("getTagAttributeAsDate", "CALENDAR", "until")} {
				if goja.IsNull(v) {
					valid = valid && want[0] == nil
					continue
				}
				obj := v.(*goja.Object)
				fn, _ := goja.AssertFunction(obj.Get("getTime"))
				ms, err := fn(obj)
				if err != nil {
					t.Fatal(err)
				}
				valid = valid && want[0] != nil && ms.ToInteger() == center
			}
			for k := 0; k < 3; k++ {
				at.Time = time.UnixMilli(center + int64(k) - 1)
				var mask int64
				if call("isAccessedAfter", "CALENDAR", "until").ToBoolean() {
					mask |= 1
				}
				if call("isAccessedBefore", "CALENDAR", "until").ToBoolean() {
					mask |= 2
				}
				if call("isAccessedAfter", "until").ToBoolean() {
					mask |= 4
				}
				if call("isAccessedBefore", "until").ToBoolean() {
					mask |= 8
				}
				valid = valid && mask == *want[k+1]
			}
			if !valid {
				tagMiss++
				if tagMiss <= 4 {
					t.Errorf("%s tag date %q differs from Ranger", zone, field)
				}
			}
			tagDates++
		}
	}
	t.Logf("%d/%d range rows, %d/%d tag-date rows match Ranger", ranges-rangeMiss, ranges, tagDates-tagMiss, tagDates)
}

func TestScriptCalendarExistingFieldLimits(t *testing.T) {
	for _, value := range []string{"100001/1/1", "2027/1/1 100001:00", "2027/1/1 00:00:-100001"} {
		if got := rangeBound(value, "UTC"); got != -1 {
			t.Errorf("oversized bound %q returned %d", value, got)
		}
	}
	if _, ok := parseTagDate("1000000/01/01"); ok {
		t.Fatal("accepted tag year outside the supported numeric range")
	}
}
