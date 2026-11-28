package main

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/mmarti42/port/internal/tzdb"
	"github.com/mmarti42/port/internal/validityschedule"
)

func compareScheduleCalendar(path string, out io.Writer) error {
	var rows []struct {
		Zone       string
		First      int64
		Schedule   json.RawMessage
		Applicable string
	}
	if err := readJSON(path, &rows); err != nil {
		return err
	}
	if len(rows) != 240 {
		return fmt.Errorf("expected 240 schedule observations, got %d", len(rows))
	}
	var count int
	for _, row := range rows {
		zone, err := tzdb.LoadLocation(row.Zone)
		if err != nil {
			return err
		}
		ev, failures := validityschedule.Compile(row.Schedule, zone, time.Time{})
		if len(failures) > 0 {
			return fmt.Errorf("%s %s: %v", row.Zone, row.Schedule, failures)
		}
		if len(row.Applicable) != 289 {
			return fmt.Errorf("%s: expected 289 observations, got %d", row.Zone, len(row.Applicable))
		}
		first := time.UnixMilli(row.First)
		for i, want := range row.Applicable {
			at := first.Add(time.Duration(i) * 15 * time.Minute)
			got := ev.Applicable(at)
			if (want != '0' && want != '1') || got != (want == '1') {
				return fmt.Errorf("%s %s at %s: Java %c, Go %t", row.Zone, row.Schedule, at.UTC(), want, got)
			}
			count++
		}
	}
	fmt.Fprintf(out, "%d/%d Java and Go calendar observations match\n", count, count)
	return nil
}
