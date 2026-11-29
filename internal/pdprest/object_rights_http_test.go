package pdprest

import "testing"

func TestGreenplumObjectRightsHTTP(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/object-rights-http", "http.json", 180)
}
