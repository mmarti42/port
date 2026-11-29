package pdprest

import "testing"

func TestGreenplumGroupEnumeration(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/group-enumeration", "http.json", 78, false)
}
