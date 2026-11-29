package pdprest

import "testing"

func TestFunctionSyntaxLinesHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/function-syntax-lines", "http.json.gz", 40, false)
}
