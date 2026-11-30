package pdprest

import "testing"

func TestGroupArrayAcceptance(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/group-array-acceptance", "http.json", 70)
}
