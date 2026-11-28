package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestDisableCustomConditionsFlag(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		args := []string{"-service", "gpdb_dev", "-policies", "../../testdata/greenplum/plugin_options/custom_conditions/snapshot.json"}
		if disabled {
			args = append(args, "-disable-custom-conditions")
		}
		var output bytes.Buffer
		if err := run(args, strings.NewReader(`{"user":"alice","accessType":"select","resource":{"elements":{"database":"analytics","schema":"public","table":"item"}}}`), &output, io.Discard); err != nil {
			t.Fatal(err)
		}
		var result struct{ IsAllowed bool }
		if err := json.Unmarshal(output.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.IsAllowed != disabled {
			t.Fatalf("flag disabled=%v, result=%s", disabled, output.Bytes())
		}
	}
}
