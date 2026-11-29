package policyevaluator

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/tzdb"
)

func TestHistoricalTagDates(t *testing.T) {
	const root = "../../testdata/greenplum/"
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(root + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var zones map[string][2]int
	var dates []string
	if err := json.Unmarshal(read("timezones/valid-zones.json"), &zones); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(read("tag-dates/dates.json"), &dates); err != nil {
		t.Fatal(err)
	}
	prev := time.Local
	t.Cleanup(func() { time.Local = prev })
	t.Setenv("ZONEINFO", "")
	digest := sha256.New()
	for _, name := range slices.Sorted(maps.Keys(zones)) {
		var err error
		time.Local, err = tzdb.LoadLocation(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range dates {
			millis := "null"
			for _, layout := range []string{"Y-M-DTh:m:s.fZ", "Y/M/D"} {
				if at, status := scriptCalendarDate(value, layout, 999999, false); status == calendarParsed {
					millis = strconv.FormatInt(at.UnixMilli(), 10)
					break
				}
			}
			row := fmt.Sprintf("%s\t%s\t%s\n", name, value, millis)
			fmt.Fprint(digest, row)
		}
	}
	actual := fmt.Sprintf("%x", digest.Sum(nil))
	if want := strings.TrimSpace(string(read("tag-dates/history.sha256"))); actual != want {
		t.Fatalf("%d zones x %d dates: got %s, want %s", len(zones), len(dates), actual, want)
	}
}

func TestHistoricalTagDateWithOperatorZone(t *testing.T) {
	// A custom location can be named like a JDK ID; its offset is authoritative.
	const offset = 1234
	for _, name := range []string{"Africa/Windhoek", "EST", "app-specific"} {
		zone := time.FixedZone(name, offset)
		at, ok := historicalTagDate([7]int{1500, 2, 29}, zone)
		if !ok || at.Unix() != -14825894400-offset {
			t.Fatalf("%s: %v valid=%v", name, at, ok)
		}
	}
}
