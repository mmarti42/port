package pdprest

import "testing"

func TestRhinoObjectSourceHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/object-source", "http.json.gz", 136, false)
}
