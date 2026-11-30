package pdprest

import "testing"

func TestGreenplumBindingDefaults(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/binding-defaults", "http.json.gz", 576, false)
}
