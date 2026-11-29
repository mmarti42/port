package pdprest

import "testing"

func TestGreenplumGraphemeBoundaryStateHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/requestprocessor/grapheme_state"
	for _, profile := range []string{"literal", "counted"} {
		t.Run(profile, func(t *testing.T) {
			compareEmbeddedHTTP(t, root, profile+"-http.json", 42, false)
		})
	}
}
