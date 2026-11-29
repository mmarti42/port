package policystore_test

import "testing"

func TestGreenplumGroupHostControls(t *testing.T) {
	checkEvalPolicies(t, "group-host-controls.json")
}
