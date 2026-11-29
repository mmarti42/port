package pdprest

import "testing"

func TestRetainedRequestStringSlots(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/retained-string-slots", "http.json", 144, false)
}
