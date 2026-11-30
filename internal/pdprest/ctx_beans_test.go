package pdprest

import "testing"

func TestGreenplumContextBeansHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/ctx-beans", "http.json.gz", 330, false)
}
