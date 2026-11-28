package validityschedule

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestRanger2026eZoneOffsets(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/timezones/valid-zones.json")
	if err != nil {
		t.Fatal(err)
	}
	var zones map[string][2]int
	if err = json.Unmarshal(raw, &zones); err != nil {
		t.Fatal(err)
	}
	if len(zones) != 594 {
		t.Fatal("review Ranger zone inventory", len(zones))
	}
	t.Setenv("ZONEINFO", "")
	matches := 0
	for name, want := range zones {
		loc, err := loadZone(name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var offsets [2]int
		for i, ms := range []int64{1799157600000, 1814796000000} {
			_, offsets[i] = time.UnixMilli(ms).In(loc).Zone()
		}
		if offsets != want {
			t.Errorf("%s: January/July %v, Ranger %v", name, offsets, want)
		} else {
			matches++
		}
	}
	t.Logf("%d/%d Ranger-accepted zone offset pairs match", matches, len(zones))
	for _, name := range []string{"Factory", "ROC", "GMT+0", "GMT-0", "\u00a0", "\u202f"} {
		if _, err = loadZone(name); err == nil {
			t.Errorf("JVM validator rejects %s", name)
		}
	}
	for _, name := range []string{"", "\t", "\u001c", "\u2003"} {
		if zone, err := loadZone(name); err != nil || zone != time.UTC {
			t.Errorf("blank JVM schedule zone %q: zone %v, error %v", name, zone, err)
		}
	}
}
