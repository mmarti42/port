package pdprest

import "testing"

func TestGreenplumScriptPrincipalUnits(t *testing.T) {
	checkJavaPrincipalHTTP(t, "../../testdata/greenplum/requestscripts/principal-units", "http.json", 156)
}
