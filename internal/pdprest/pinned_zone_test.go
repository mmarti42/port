package pdprest

import (
	"testing"
	"time"

	"github.com/mmarti42/port/internal/tzdb"
)

func TestGreenplumPinnedZoneHTTP(t *testing.T) {
	old := time.Local
	defer func() { time.Local = old }()
	for _, tc := range []struct{ zone, file string }{{"UTC", "http-utc.json"}, {"America/Vancouver", "http-vancouver.json"}} {
		t.Run(tc.zone, func(t *testing.T) {
			loc, err := tzdb.LoadLocation(tc.zone)
			if err != nil {
				t.Fatal(err)
			}
			time.Local = loc
			checkEmbeddedHTTP(t, "../../testdata/greenplum/timezones", tc.file, 24)
		})
	}
}
