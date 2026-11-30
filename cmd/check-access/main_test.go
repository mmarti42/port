package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
)

func TestEmbeddedAuthorizeCommand(t *testing.T) {
	const input = `{"user":{"name":"alice"},"access":{"resource":{"name":"database:identity_2"},"action":"alice","permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}`
	args := []string{"-type", "authorize", "-service", "gpdb_dev", "-policies", "../../testdata/greenplum/requestscripts/string-identities/policies.json"}
	var out bytes.Buffer
	if err := run(args, strings.NewReader(input), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var got authz.Result
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	right := got.Permissions["select"].Access
	if got.Decision != "DENY" || got.Reason != "JavaScript execution is disabled" || right.Decision != "DENY" ||
		right.Reason != got.Reason || right.Policy.ID != 61002 || right.Policy.Version == nil || *right.Policy.Version != 1 {
		t.Fatalf("embedded authorize: %s", out.Bytes())
	}
	if err := run(args, strings.NewReader(input+input), io.Discard, io.Discard); err == nil {
		t.Fatal("accepted two embedded documents as one request")
	}
}

func TestRhinoLocaleDoesNotEnableJavaScript(t *testing.T) {
	const policies = "../../testdata/greenplum/requestscripts/function-locale-messages/policies.json"
	const request = `{"user":{"name":"alice","groups":["staff"]},"access":{"resource":{"name":"database:return-semicolon-close-en"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev","additionalInfo":{"rhinoLocale":"fr-FR"}}}`
	for _, locale := range []string{"", "en-US", "fr-FR", "zh-CN"} {
		args := []string{"-type", "authorize", "-service", "gpdb_dev", "-policies", policies}
		if locale != "" {
			args = append(args, "-rhino-locale", locale)
		}
		var out bytes.Buffer
		if err := run(args, strings.NewReader(request), &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		var got authz.Result
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Decision != "DENY" || got.Reason != "JavaScript execution is disabled" {
			t.Fatalf("locale %q: %s, %v", locale, out.Bytes(), err)
		}
	}
}

func TestGreenplumNameMappingCommand(t *testing.T) {
	args := []string{"-service", "gpdb_dev", "-policies", filepath.Join("..", "..", "testdata", "greenplum", "requestprocessor", "surrogate_access.json")}
	const input = `{"user":"😀x","resource":{"elements":{"database":"orders"}},"accessType":"select"}`
	for _, enabled := range []bool{false, true} {
		if enabled {
			args = append(args, "-name-transformation")
		}
		var out bytes.Buffer
		if err := run(args, strings.NewReader(input), &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		var decision model.AccessResult
		if err := json.Unmarshal(out.Bytes(), &decision); err != nil {
			t.Fatal(err)
		}
		if decision.IsAllowed != enabled || enabled && decision.PolicyID != 290023 {
			t.Fatalf("name transformation %v: %+v", enabled, decision)
		}
	}
}

func TestNamedDirectoryAccessCommand(t *testing.T) {
	dir := t.TempDir()
	raw, err := os.ReadFile("../../testdata/greenplum/greenplum_access.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "worker_gpdb_dev.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	const request = `{"user":"alice","resource":{"elements":{"database":"analytics","schema":"public","table":"orders"}},"accessType":"select"}`
	for _, source := range []string{"-local-policy-dir", "-embedded-policy-dir"} {
		args := []string{"-service", "gpdb_dev", source, dir, "-app-type", "worker"}
		var out bytes.Buffer
		if err := run(args, strings.NewReader(request), &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		var got model.AccessResult
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || !got.IsAllowed || got.PolicyID != 101 {
			t.Fatalf("%s: %s, %v", source, &out, err)
		}
		if err := run(append(args, "-policies", filepath.Join(dir, "absent.json")), strings.NewReader(request), io.Discard, io.Discard); err == nil {
			t.Errorf("%s ignored missing explicit override", source)
		}
	}
}

func TestGreenplumAccessCommand(t *testing.T) {
	args := []string{"-service", "gpdb_dev", "-policies", filepath.Join("..", "..", "testdata", "greenplum", "greenplum_access.json")}
	const request = `{"user":"alice","resource":{"elements":{"database":"analytics","schema":"public","table":"orders"}},"accessType":"select"}`
	for _, tc := range []struct {
		name, input    string
		allowed, valid bool
	}{
		{"grant", request, true, true},
		{"explicit deny", strings.Replace(request, "select", "insert", 1), false, true},
		{"undeclared request field", strings.Replace(request, "{", `{"unknownRequestField":{"ignored":true},`, 1), false, false},
		{"two requests", request + request, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			err := run(args, strings.NewReader(tc.input), &output, io.Discard)
			if (err == nil) != tc.valid {
				t.Fatalf("err=%v, output=%s", err, &output)
			}
			if !tc.valid {
				if output.Len() != 0 {
					t.Fatalf("published a decision after input error: %s", &output)
				}
				return
			}
			var result model.AccessResult
			if err := json.Unmarshal(output.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if !result.IsAccessDetermined || result.IsAllowed != tc.allowed || result.PolicyID != 101 || result.PolicyVersion == nil || *result.PolicyVersion != 7 {
				t.Fatalf("unexpected decision: %s", &output)
			}
		})
	}
}
