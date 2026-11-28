package pdprest

import "testing"

func TestGreenplumMathF16Round(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/math-f16round", "http.json", 64)
}
