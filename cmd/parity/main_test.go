package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOracleRequiresFieldsAndUniqueRows(t *testing.T) {
	const row = `{"suite":"suite.json","name":"access","determined":true,"allowed":false,"audited":true,"policyId":-1,"policyVersion":null}`
	for _, test := range []struct {
		name, data string
		valid      bool
	}{
		{"null policy version", "[" + row + "]", true},
		{"missing decision", "[" + strings.Replace(row, `"allowed":false,`, "", 1) + "]", false},
		{"missing version", "[" + strings.Replace(row, `,"policyVersion":null`, "", 1) + "]", false},
		{"duplicate", "[" + row + "," + row + "]", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "java.json")
			if err := os.WriteFile(path, []byte(test.data), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := loadOracle(path)
			if (err == nil) != test.valid {
				t.Fatalf("valid=%v, err=%v", test.valid, err)
			}
		})
	}
}

func TestPolicyIDMismatchIncludesScenarioAndValues(t *testing.T) {
	var output bytes.Buffer
	diffs := checkField(&output, key{"fixture", "denied request"}, "policyId", int64(-1), int64(3))
	if diffs != 1 || !strings.Contains(output.String(), "fixture / denied request: policyId: expected -1, got 3") {
		t.Fatal(output.String())
	}
}
