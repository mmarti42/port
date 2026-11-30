package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestDisableCustomConditionsFlagCannotBypassScriptDenial(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		args := []string{"-service", "gpdb_dev", "-policies", "../../testdata/greenplum/plugin_options/custom_conditions/snapshot.json"}
		if disabled {
			args = append(args, "-disable-custom-conditions")
		}
		var output bytes.Buffer
		if err := run(args, strings.NewReader(`{"user":"alice","accessType":"select","resource":{"elements":{"database":"analytics","schema":"public","table":"item"}}}`), &output, io.Discard); err != nil {
			t.Fatal(err)
		}
		var result model.AccessResult
		if err := json.Unmarshal(output.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.IsAllowed || !result.IsAccessDetermined || result.Reason != "JavaScript execution is disabled" ||
			result.PolicyID != 1102 || result.PolicyVersion == nil || *result.PolicyVersion != 1 {
			t.Fatalf("flag disabled=%v, result=%s", disabled, output.Bytes())
		}
	}
}
