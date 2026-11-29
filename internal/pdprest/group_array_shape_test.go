package pdprest

import "testing"

func TestGroupArrayShape(t *testing.T) {
	const dir = "../../testdata/greenplum/requestscripts/group-array-acceptance"
	checkEmbeddedHTTP(t, dir, "shape.json", 41)
	checkEmbeddedHTTP(t, dir, "ordered.json", 2)
	checkEmbeddedHTTP(t, dir, "mapped.json", 9)
	checkEmbeddedHTTP(t, dir, "merged.json", 7)
}
