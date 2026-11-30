package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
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

func TestTransformComparisonPreservesNullAndEmpty(t *testing.T) {
	const raw = `{"policyType":1,"maskType":"MASK_CUSTOM","maskCondition":null,"maskValue":"","filterExpr":null,
		"additionalInfo":{"maskType":"MASK_CUSTOM","maskCondition":null,"maskedValue":""},"maskEnabled":true,"rowFilterEnabled":false}`
	var row oracleRow
	if err := json.Unmarshal([]byte(raw), &row); err != nil {
		t.Fatal(err)
	}
	var ref observation
	if err := ref.readTransform(row); err != nil {
		t.Fatal(err)
	}
	got := ref.TransformResult
	got.MaskValue = nil
	var out bytes.Buffer
	differences, err := compareResult(&out, key{Suite: "example", Name: "mask", Kind: model.DataMask}, expected{}, ref, got)
	if err != nil || differences == 0 || !strings.Contains(out.String(), "additionalInfo.maskedValue") || !strings.Contains(out.String(), "maskValue") {
		t.Fatalf("differences=%d error=%v output=%s", differences, err, &out)
	}
	row.MaskCondition = nil
	if err := ref.readTransform(row); err == nil {
		t.Fatal("accepted an omitted nullable Java observation")
	}
}

func TestRepeatedUpstreamTestNameUsesFixturePosition(t *testing.T) {
	const base = `{"suite":"a.json","name":"same","policyType":0,"determined":true,"allowed":false,"audited":false,"policyId":-1,"policyVersion":null`
	rows := "[" + base + `,"caseIndex":0},` + base + `,"caseIndex":1}]`
	path := filepath.Join(t.TempDir(), "oracle.json")
	if err := os.WriteFile(path, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := loadOracle(path)
	if err != nil || len(got) != 2 {
		t.Fatalf("loaded %d observations: %v", len(got), err)
	}
}

func TestRawScriptContractPreservesJavaAndChecksNativeDenial(t *testing.T) {
	target := key{"greenplum_programs.json", "branch alice", 0, 0}
	// Stock fixtures assert access independently of the native product profile.
	allowed := true
	version := int64(2)
	ref := observation{TransformResult: model.TransformResult{AccessResult: model.AccessResult{
		IsAllowed: true, IsAccessDetermined: true, IsAudited: true, PolicyID: 851, PolicyVersion: &version,
	}}}
	denial := model.AccessResult{IsAccessDetermined: true, IsAudited: true, PolicyID: 851, PolicyVersion: &version, Reason: "JavaScript execution is disabled"}
	ref.productDenial = &denial
	for _, sample := range []struct {
		name   string
		native model.AccessResult
		stock  bool
		valid  bool
	}{
		{"both contracts", denial, allowed, true},
		{"unrestricted native", ref.AccessResult, allowed, false},
		{"wrong stock expectation", denial, false, false},
	} {
		t.Run(sample.name, func(t *testing.T) {
			var log bytes.Buffer
			n, err := compareResult(&log, target, expected{Allowed: &sample.stock}, ref, model.TransformResult{AccessResult: sample.native})
			if err != nil || (n == 0) != sample.valid {
				t.Fatalf("differences %d, err %v: %s", n, err, &log)
			}
		})
	}
	wrong := denial
	wrong.Reason = ""
	if n, err := compareResult(&bytes.Buffer{}, target, expected{Allowed: &allowed}, ref, model.TransformResult{AccessResult: wrong}); err != nil || n == 0 {
		t.Fatalf("missing DENY reason: differences %d, err %v", n, err)
	}
	mask := "CUSTOM"
	typed := key{"example.json", "mask with script", model.DataMask, 0}
	if n, err := compareResult(&bytes.Buffer{}, typed, expected{}, ref, model.TransformResult{AccessResult: denial, MaskType: &mask}); err != nil || n == 0 {
		t.Fatalf("denial with a SQL obligation: differences %d, err %v", n, err)
	}
	// A partial or renamed original corpus cannot silently use indexed exceptions.
	ref.productDenial = nil
	if _, err := applyRawScriptContract(map[key]observation{target: ref}); err == nil {
		t.Fatal("accepted incomplete original script corpus")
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
