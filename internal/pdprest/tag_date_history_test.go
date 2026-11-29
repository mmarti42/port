package pdprest

import (
	"testing"
	"time"

	"github.com/mmarti42/port/internal/tzdb"
)

func TestTagDateHistoryHTTP(t *testing.T) {
	previous := time.Local
	t.Cleanup(func() { time.Local = previous })
	t.Setenv("ZONEINFO", "")
	for file, zone := range map[string]string{"http-utc.json": "UTC", "http-kolkata.json": "Asia/Kolkata"} {
		t.Run(zone, func(t *testing.T) {
			var err error
			time.Local, err = tzdb.LoadLocation(zone)
			if err != nil {
				t.Fatal(err)
			}
			checkEmbeddedHTTP(t, "../../testdata/greenplum/tag-dates", file, 25)
		})
	}
}
