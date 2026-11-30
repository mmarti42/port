package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestUserStoreDedupFlag(t *testing.T) {
	dir := "../../testdata/greenplum/userstore"
	raw, err := os.ReadFile(filepath.Join(dir, "dedup.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct{ Store json.RawMessage }
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	users := filepath.Join(t.TempDir(), "users.json")
	if err = os.WriteFile(users, fixture.Store, 0600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"", "-dedup-strings=true", "-dedup-strings=false"} {
		args := []string{"-service", "gpdb_dev", "-policies", filepath.Join(dir, "dedup-policies.json"), "-userstore", users}
		if flag != "" {
			args = append(args, flag)
		}
		var output bytes.Buffer
		req := `{"user":"z","accessType":"select","resource":{"elements":{"database":"names"}}}`
		if err := run(args, strings.NewReader(req), &output, io.Discard); err != nil {
			t.Fatal(err)
		}
		var result model.AccessResult
		if err = json.Unmarshal(output.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.IsAllowed || !result.IsAccessDetermined || result.Reason != "JavaScript execution is disabled" ||
			result.PolicyID != 851 || result.PolicyVersion == nil || *result.PolicyVersion != 2 {
			t.Fatalf("%s: %s", flag, output.String())
		}
	}
}
