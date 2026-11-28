package pdprest

import "testing"

func TestGreenplumGroupEnumeration(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/group-enumeration", "http.json", 78)
}
