package pdprest

import (
	"testing"
	"time"
)

func TestGreenplumScriptCalendarHTTP(t *testing.T) {
	previous := time.Local
	defer func() { time.Local = previous }()
	for _, tc := range []struct{ zone, file string }{{"UTC", "http-utc.json"}, {"America/New_York", "http-new-york.json"}} {
		t.Run(tc.zone, func(t *testing.T) {
			local, err := time.LoadLocation(tc.zone)
			if err != nil {
				t.Fatal(err)
			}
			time.Local = local
			checkEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/date-calendar", tc.file, 24)
		})
	}
}
