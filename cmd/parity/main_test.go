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

func TestRunRejectsMismatchedPolicyIDEvenWhenAccessMatches(t *testing.T) {
	dir := t.TempDir()
	fixture := filepath.Join(dir, "fixture.json")
	oracle := filepath.Join(dir, "java.json")
	data := `{
	  "serviceDef":{"name":"greenplum","resources":[{"name":"database"}],"accessTypes":[{"name":"select"}]},
	  "policies":[{"id":3,"resources":{"database":{"values":["db"]}},"denyPolicyItems":[{"users":["bob"],"accesses":[{"type":"select"}]}]}],
	  "tests":[{"name":"denied request","request":{"user":"bob","accessType":"select","resource":{"elements":{"database":"db"}}},"result":{"isAllowed":false,"isAudited":true}}]
	}`
	if err := os.WriteFile(fixture, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	row := `[{"suite":"fixture.json","name":"denied request","determined":true,"allowed":false,"audited":true,"policyId":-1,"policyVersion":null}]`
	if err := os.WriteFile(oracle, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err := run(oracle, []string{fixture}, &output)
	if err == nil || !strings.Contains(output.String(), "fixture.json / denied request: policyId: expected -1, got 3") {
		t.Fatalf("err=%v, output=%q", err, output.String())
	}
}
