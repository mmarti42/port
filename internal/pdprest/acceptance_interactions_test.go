package pdprest

import "testing"

func TestGreenplumAcceptanceInteractions(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/acceptance-interactions", "http.json.gz", 800, false)
}
