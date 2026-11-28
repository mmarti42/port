package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/resourceacl"
)

func TestOfflineRoleACLs(t *testing.T) {
	roles := filepath.Join(t.TempDir(), "roles.json")
	if err := os.WriteFile(roles, []byte(`{"serviceName":"gpdb_dev","roleVersion":1,"rangerRoles":[{"name":"analyst","users":[{"name":"alice"}]}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-service", "gpdb_dev", "-policies", "../../testdata/greenplum/acl/greenplum_permissions.json", "-roles", roles, "-type", "acl"}
	for _, expand := range []bool{false, true} {
		flags := args
		if expand {
			flags = append(flags, "-disable-role-resolution=false")
		}
		req := strings.NewReader(`{"resource":{"elements":{"database":"lab","schema":"acl","table":"basic"}}}`)
		var out, diagnostics bytes.Buffer
		if err := run(flags, req, &out, &diagnostics); err != nil {
			t.Fatalf("%v: %s", err, &diagnostics)
		}
		var result resourceacl.ACLs
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if (result.Users["alice"]["select"].Result == resourceacl.Allowed) != expand || (result.Roles["analyst"]["select"].Result == resourceacl.Allowed) == expand {
			t.Fatalf("expand=%t got %s", expand, out.String())
		}
	}
}
