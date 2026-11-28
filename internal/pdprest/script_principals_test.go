package pdprest

import "testing"

func TestGreenplumScriptPrincipalUnits(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/principal-units", "http.json", 156)
}
