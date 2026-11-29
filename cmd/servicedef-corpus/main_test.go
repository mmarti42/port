package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func example(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/greenplum/service-def-acceptance/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDefinitionRequiresExplicitRightsWhenUnrestricted(t *testing.T) {
	raw := example(t, "seed-servicedef.json")
	if _, _, err := prepare(raw, matrix{}); err == nil || !strings.Contains(err.Error(), "explicit rights matrix") {
		t.Fatalf("got %v", err)
	}
	var rights matrix
	if err := json.Unmarshal(example(t, "seed-rights.json"), &rights); err != nil {
		t.Fatal(err)
	}
	p, def, err := prepare(raw, rights)
	if err != nil {
		t.Fatal(err)
	}
	source := buildSource(p, def)
	if len(source["policies"].([]any)) != 2 || len(source["tests"].([]any)) != 16 {
		t.Fatalf("not isolated single grants: %+v", source)
	}
	if p.Origin["table"] != "explicit matrix" {
		t.Fatal(p)
	}
}

func TestRestrictedDifferentHierarchyAndWrapper(t *testing.T) {
	raw := example(t, "branched-servicedef.json")
	p, def, err := prepare(raw, matrix{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Paths["relation"], "/") != "catalog/namespace/relation" || len(p.Objects) != 3 {
		t.Fatal(p)
	}
	if len(buildSource(p, def)["policies"].([]any)) != 4 {
		t.Fatal("missing restricted grants")
	}
	wrapper, _ := json.Marshal(map[string]any{"serviceDef": json.RawMessage(raw), "policies": []any{map[string]any{"conditions": "ignored downloaded policy"}}})
	wrapped, _, err := prepare(wrapper, matrix{})
	if err != nil || !jsonEqual(p.Definition, wrapped.Definition) {
		t.Fatalf("%v", err)
	}
	_, _, err = prepare(raw, matrix{Objects: map[string][]string{"relation": {"run"}}})
	if err == nil || !strings.Contains(err.Error(), "outside relation.accessTypeRestrictions") {
		t.Fatalf("got %v", err)
	}
}

func TestRejectUnsafeAndAmbiguousInputBeforeJava(t *testing.T) {
	base := string(example(t, "branched-servicedef.json"))
	for name, raw := range map[string]string{
		"duplicate":                `{"name":"greenplum","name":"other"}`,
		"trailing":                 base + ` {}`,
		"custom matcher":           strings.Replace(base, `"name": "relation"`, `"name": "relation", "matcher": "example.RemoteClass"`, 1),
		"custom root class":        strings.Replace(base, `"name": "greenplum"`, `"name": "greenplum", "implClass": "example.RemoteClass"`, 1),
		"enricher":                 strings.Replace(base, `"name": "greenplum"`, `"name": "greenplum", "contextEnrichers": [{"enricher":"org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher"}]`, 1),
		"unknown parent":           strings.Replace(base, `"parent": "catalog"`, `"parent": "unknown"`, 1),
		"non-increasing level":     strings.Replace(base, `"level": 30`, `"level": 10`, 1),
		"unknown restricted right": strings.Replace(base, `"read_row"`, `"not_declared"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := prepare([]byte(raw), matrix{}); err == nil {
				t.Fatal("invalid definition accepted")
			}
		})
	}
}

func TestReplayIsStrictAndRejectsOverrides(t *testing.T) {
	// A real valid frozen corpus is replayed by the container smoke. This test
	// verifies no ExpectedGo or malformed route can turn a mismatch green.
	root := t.TempDir()
	raw := example(t, "seed-servicedef.json")
	var def any
	_ = json.Unmarshal(raw, &def)
	for name, value := range map[string]any{
		"policies.json": map[string]any{"serviceName": "gpdb_dev", "serviceDef": def, "policies": []any{}},
		"roles.json":    map[string]any{"roleVersion": 1, "rangerRoles": []any{}},
		"http.json":     map[string]any{"snapshot": "policies.json", "rolesFile": "roles.json", "cases": []any{map[string]any{"name": "untrusted override", "path": "/authz/v1/authorize", "expectedGo": map[string]any{"status": 200}}}},
	} {
		if err := write(filepath.Join(root, name), value); err != nil {
			t.Fatal(err)
		}
	}
	if err := replay(root); err == nil || !strings.Contains(err.Error(), "forbidden ExpectedGo") {
		t.Fatalf("got %v", err)
	}
}

func TestReplayRequiresOriginalInputs(t *testing.T) {
	root := t.TempDir()
	var def any
	if err := json.Unmarshal(example(t, "seed-servicedef.json"), &def); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{
		"policies.json": map[string]any{"serviceName": "gpdb_dev", "serviceDef": def, "policies": []any{}},
		"roles.json":    map[string]any{"roleVersion": 1, "rangerRoles": []any{}},
		"http.json": map[string]any{"snapshot": "policies.json", "rolesFile": "roles.json", "cases": []any{map[string]any{
			"name": "unexpected HTTP error cannot replace decision", "path": "/authz/v1/authorize", "caller": "delegate",
			"body":     `{"user":{"name":"reader"},"access":{"resource":{"name":"table:sample_database/sample_schema/orders"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev","accessTime":1738368000000}}`,
			"expected": map[string]any{"status": 500, "contentType": "application/json", "json": map[string]any{"code": "INTERNAL_SERVER_ERROR", "message": "Internal Server Error"}},
		}}},
	} {
		if err := write(filepath.Join(root, name), value); err != nil {
			t.Fatal(err)
		}
	}
	if err := replay(root); err == nil || !strings.Contains(err.Error(), "original definition input") {
		t.Fatalf("got %v", err)
	}
}

func jsonEqual(a, b []byte) bool {
	var x, y any
	_ = json.Unmarshal(a, &x)
	_ = json.Unmarshal(b, &y)
	xs, _ := json.Marshal(x)
	ys, _ := json.Marshal(y)
	return string(xs) == string(ys)
}
