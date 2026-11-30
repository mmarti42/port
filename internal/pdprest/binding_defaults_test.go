package pdprest

import (
	"os"
	"testing"
)

func TestGreenplumBindingDefaults(t *testing.T) {
	if os.Getenv("GP6_STRICT_ACCEPTANCE") != "1" {
		t.Skip("open Ranger parity case: run with GP6_STRICT_ACCEPTANCE=1")
	}
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/binding-defaults", "http.json.gz", 576, false)
}
