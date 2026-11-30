package pdprest

import "testing"

func TestGreenplumBindingRest(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/binding-rest", "http.json.gz", 27, false)
}
