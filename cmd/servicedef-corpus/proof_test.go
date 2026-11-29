package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func generatedFiles(t *testing.T) (string, httpSuite) {
	t.Helper()
	root := t.TempDir()
	in := filepath.Join(root, "input.json")
	rights := filepath.Join(root, "rights.json")
	if err := os.WriteFile(in, example(t, "seed-servicedef.json"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rights, example(t, "seed-rights.json"), 0644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "result")
	if err := run(in, rights, dir, ""); err != nil {
		t.Fatal(err)
	}
	var source map[string]any
	if err := readJSONFile(filepath.Join(dir, "source.json"), &source); err != nil {
		t.Fatal(err)
	}
	if err := write(filepath.Join(dir, "roles.json"), source["roles"]); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"tests", "roles", "casePrefix"} {
		delete(source, key)
	}
	if err := write(filepath.Join(dir, "policies.json"), source); err != nil {
		t.Fatal(err)
	}
	suite := httpSuite{Snapshot: "policies.json", RolesFile: "roles.json"}
	for path, count := range map[string]int{"/authz/v1/authorize": 24, "/authz/v1/authorizeMulti": 4, "/authz/v1/permissions": 4} {
		for n := 0; n < count; n++ {
			suite.Cases = append(suite.Cases, httpCase{Name: fmt.Sprintf("%s-%d", path, n), Path: path, Expected: responseNode{Status: 200, ContentType: "application/json", JSON: map[string]any{"decision": "ALLOW"}}})
		}
	}
	return dir, suite
}

func TestCompleteCoverageCannotCollapseToPositiveGrants(t *testing.T) {
	dir, suite := generatedFiles(t)
	if _, err := validateGenerated(dir, suite); err != nil {
		t.Fatal(err)
	}
	suite.Cases = suite.Cases[:2]
	if _, err := validateGenerated(dir, suite); err == nil || !strings.Contains(err.Error(), "incomplete generated coverage") {
		t.Fatalf("got %v", err)
	}
}

func TestGeneratedSourceAndPoliciesCannotBeEditedIndependently(t *testing.T) {
	dir, suite := generatedFiles(t)
	var policies map[string]any
	if err := readJSONFile(filepath.Join(dir, "policies.json"), &policies); err != nil {
		t.Fatal(err)
	}
	policies["policies"].([]any)[0].(map[string]any)["isEnabled"] = false
	if err := write(filepath.Join(dir, "policies.json"), policies); err != nil {
		t.Fatal(err)
	}
	if _, err := validateGenerated(dir, suite); err == nil || !strings.Contains(err.Error(), "policies/roles differ") {
		t.Fatalf("got %v", err)
	}
}

func TestResponseNumbersPreserveAll64Bits(t *testing.T) {
	var a, b any
	if err := decode([]byte(`{"id":9007199254740992,"version":9223372036854775807}`), &a); err != nil {
		t.Fatal(err)
	}
	if err := decode([]byte(`{"id":9007199254740993,"version":9223372036854775807}`), &b); err != nil {
		t.Fatal(err)
	}
	if sameNode(a, b) {
		t.Fatal("distinct integers above 2^53 compared equal")
	}
	if !sameNode(a, a) {
		t.Fatal("exact large integer changed")
	}
	if sameNode(map[string]any{"id": nil}, map[string]any{}) {
		t.Fatal("null and missing compared equal")
	}
}

func TestGrantRequiresActualPolicyIdentityAndVersion(t *testing.T) {
	parse := func(id, version string) map[string]any {
		var body map[string]any
		data := fmt.Sprintf(`{"decision":"ALLOW","permissions":{"select":{"access":{"decision":"ALLOW","policy":{"id":%s,"version":%s}}}}}`, id, version)
		if err := decode([]byte(data), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	if err := checkGrantNode(parse("8100", "8103"), "select", grantControl{8100, 8103}); err != nil {
		t.Fatal(err)
	}
	if err := checkGrantNode(parse("8101", "8104"), "select", grantControl{8100, 8103}); err == nil {
		t.Fatal("alternative policy was counted as the original grant")
	}
	if err := checkGrantNode(parse("8100", "9007199254740992"), "select", grantControl{8100, 9007199254740993}); err == nil {
		t.Fatal("version precision was lost")
	}
	if err := checkGrantNode(parse("8100", "9223372036854775808"), "select", grantControl{8100, 1}); err == nil {
		t.Fatal("out-of-range version was accepted")
	}
}

func TestFullJavaNodeAndRawHTTPMustAgree(t *testing.T) {
	var first, second any
	_ = decode([]byte(`{"decision":"ALLOW","policy":{"id":9007199254740992}}`), &first)
	_ = decode([]byte(`{"decision":"ALLOW","policy":{"id":9007199254740993}}`), &second)
	data, _ := json.Marshal(first)
	suite := httpSuite{Cases: []httpCase{{Name: "x", Expected: responseNode{200, "application/json", first}}}}
	rows := []javaObservation{{Name: "x", Status: 200, ContentType: "application/json", JSON: first, RawBody: string(data)}}
	if err := compareJava(suite, rows); err != nil {
		t.Fatal(err)
	}
	rows[0].JSON = second
	if err := compareJava(suite, rows); err == nil {
		t.Fatal("different complete Java node accepted")
	}
	rows[0].JSON = first
	rows[0].RawBody = `{"decision":"DENY"}`
	if err := compareJava(suite, rows); err == nil {
		t.Fatal("fabricated decoded node accepted instead of actual HTTP body")
	}
}

func TestWrapperPersistsOnlyDefinitionProjection(t *testing.T) {
	root := t.TempDir()
	var definition any
	if err := decode(example(t, "seed-servicedef.json"), &definition); err != nil {
		t.Fatal(err)
	}
	wrapped, err := json.Marshal(map[string]any{"serviceDef": definition, "policies": []any{map[string]any{"name": "INNOCUOUS_SENTINEL_DO_NOT_COPY"}}, "other": "INNOCUOUS_SENTINEL_DO_NOT_COPY"})
	if err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(root, "wrapper.json")
	rights := filepath.Join(root, "rights.json")
	out := filepath.Join(root, "result")
	if err = os.WriteFile(in, wrapped, 0644); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(rights, example(t, "seed-rights.json"), 0644); err != nil {
		t.Fatal(err)
	}
	if err = run(in, rights, out, ""); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		body, err := os.ReadFile(filepath.Join(out, file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "INNOCUOUS_SENTINEL") {
			t.Fatalf("wrapper data copied into %s", file.Name())
		}
	}
	var p plan
	if err = readJSONFile(filepath.Join(out, "plan.json"), &p); err != nil {
		t.Fatal(err)
	}
	if p.InputKind != "wrapper.serviceDef" || p.InputSHA == p.DefinitionSHA {
		t.Fatalf("missing distinct provenance: %+v", p)
	}
	projection, err := os.ReadFile(filepath.Join(out, "definition-input.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !jsonEqual(projection, example(t, "seed-servicedef.json")) {
		t.Fatal("definition projection changed")
	}
}
