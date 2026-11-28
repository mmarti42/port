package pdprest

import "testing"

func TestGreenplumResourcePaths(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/resource-paths", "http.json", 66)
}
