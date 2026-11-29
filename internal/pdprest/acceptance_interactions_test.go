package pdprest

import "testing"

func TestGreenplumAcceptanceInteractions(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/acceptance-interactions", "http.json.gz", 800, false)
}

func TestGreenplumPriorityExceptions(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/priority-exceptions", "http.json.gz", 544, false)
}
