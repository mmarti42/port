package pdprest

import "testing"

func TestGreenplumBindingEffects(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/binding-effects", "http.json", 52, false)
}
