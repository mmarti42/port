package pdprest

import "testing"

func TestGreenplumWellFormedStrings(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/well-formed", "http.json", 107)
}
