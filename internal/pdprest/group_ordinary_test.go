package pdprest

import "testing"

func TestGreenplumOrdinaryGroupIteration(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/group-ordinary", "http.json", 429, false)
}
