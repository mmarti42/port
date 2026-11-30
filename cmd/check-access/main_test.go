package main

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestEmbeddedAuthorizeCommand(t *testing.T) {
	const input = `{"user":{"name":"alice"},"access":{"resource":{"name":"database:identity_2"},"action":"alice","permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}`
	args := []string{"-type", "authorize", "-service", "gpdb_dev", "-policies", "../../testdata/greenplum/requestscripts/string-identities/policies.json"}
	var out bytes.Buffer
	if err := run(args, strings.NewReader(input), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Decision    string
		Permissions map[string]struct {
			Access struct{ Policy struct{ ID int64 } }
		}
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Decision != "DENY" || got.Permissions["select"].Access.Policy.ID != -1 {
		t.Fatalf("embedded authorize: %s, %v", out.Bytes(), err)
	}
	if err := run(args, strings.NewReader(input+input), io.Discard, io.Discard); err == nil {
		t.Fatal("accepted two embedded documents as one request")
	}
}

func TestRhinoLocaleCommand(t *testing.T) {
	const policies = "../../testdata/greenplum/requestscripts/function-locale-messages/policies.json"
	const request = `{"user":{"name":"alice","groups":["staff"]},"access":{"resource":{"name":"database:return-semicolon-close-en"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev","additionalInfo":{"rhinoLocale":"fr-FR"}}}`
	for _, tc := range []struct{ locale, decision string }{{"", "ALLOW"}, {"en-US", "ALLOW"}, {"fr-FR", "DENY"}, {"zh-CN", "DENY"}} {
		args := []string{"-type", "authorize", "-service", "gpdb_dev", "-policies", policies}
		if tc.locale != "" {
			args = append(args, "-rhino-locale", tc.locale)
		}
		var out bytes.Buffer
		if err := run(args, strings.NewReader(request), &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		var got struct{ Decision string }
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Decision != tc.decision {
			t.Fatalf("locale %q: %s, %v", tc.locale, out.Bytes(), err)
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
