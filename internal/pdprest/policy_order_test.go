package pdprest

import "testing"

func TestGreenplumPolicyOrder(t *testing.T) {
	for _, order := range []string{"abc", "acb", "bac", "bca", "cab", "cba"} {
		t.Run(order, func(t *testing.T) {
			compareEmbeddedHTTP(t, "../../testdata/greenplum/policy-order/"+order, "http.json.gz", 26, false)
		})
	}
}
