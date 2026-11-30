package pdprest

import "testing"

func TestRhinoObjectSourceBoundariesHTTP(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/object-source-open", "http.json.gz", 12)
}
