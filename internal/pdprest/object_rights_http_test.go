package pdprest

import "testing"

func TestGreenplumObjectRightsHTTP(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/object-rights-http", "http.json", 180)
}

func TestGreenplumBatchGrants(t *testing.T) {
	const root = "../../testdata/greenplum/batch-grants"
	t.Run("pairs", func(t *testing.T) { compareEmbeddedHTTP(t, root, "http.json.gz", 2916, false) })
	t.Run("full-width", func(t *testing.T) { compareEmbeddedHTTP(t, root+"/full-width", "http.json.gz", 116, false) })
}

func TestGreenplumSingleObjectGrantsHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/object-rights-http/"
	for _, suite := range []struct {
		profile string
		count   int
	}{
		{"isolated", 580},
		{"implied", 40},
	} {
		t.Run(suite.profile, func(t *testing.T) {
			compareEmbeddedHTTP(t, root+suite.profile, "http.json", suite.count, false)
		})
	}
}
