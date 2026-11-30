package pdprest

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A rejected snapshot must not hide the remaining original Java responses.
func TestRhinoObjectSourceBoundariesHTTP(t *testing.T) {
	if os.Getenv("GP6_STRICT_ACCEPTANCE") != "1" {
		t.Skip("strict comparison of pending Rhino source operations")
	}
	const dir = "../../testdata/greenplum/requestscripts/object-source-open"
	raw, err := os.ReadFile(filepath.Join(dir, "policies.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot map[string]json.RawMessage
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	var policies []json.RawMessage
	if err := json.Unmarshal(snapshot["policies"], &policies); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(filepath.Join(dir, "http.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	stream, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	var frozen struct{ Cases []json.RawMessage }
	if err := json.NewDecoder(stream).Decode(&frozen); err != nil {
		t.Fatal(err)
	}
	if len(frozen.Cases) != 12 || len(policies) != len(frozen.Cases) {
		t.Fatal("incomplete single-request policy corpus")
	}
	write := func(t *testing.T, path string, value any) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for i, test := range frozen.Cases {
		var item, policy struct{ Name string }
		if err := json.Unmarshal(test, &item); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(policies[i], &policy); err != nil {
			t.Fatal(err)
		}
		name, _, _ := strings.Cut(item.Name, "/")
		if name != policy.Name {
			t.Fatalf("request %q is paired with policy %q", item.Name, policy.Name)
		}
		t.Run(name, func(t *testing.T) {
			single := t.TempDir()
			selected, err := json.Marshal(policies[i : i+1])
			if err != nil {
				t.Fatal(err)
			}
			snapshot["policies"] = selected
			write(t, filepath.Join(single, "policies.json"), snapshot)
			write(t, filepath.Join(single, "http.json"), map[string]any{
				"snapshot": "policies.json",
				"cases":    []json.RawMessage{test},
			})
			compareEmbeddedHTTP(t, single, "http.json", 1, false)
		})
	}
}
