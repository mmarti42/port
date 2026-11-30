package pdprest

import "testing"

func TestRhinoArraySourceHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/array-source", "http.json.gz", 100, false)
}

func TestRhinoArraySourceHistoricalHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/array-source/historical", "http.json", 1, false)
}
