package pdprest

import "testing"

func TestClosedFunctionObjectResultsHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/closed-function-object-results", "http.json.gz", 68, false)
}
