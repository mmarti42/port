package refresher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

func TestNamedFileGreenplumStages(t *testing.T) {
	const fixtures = "../../testdata/greenplum"
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(fixtures, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var stages []struct {
		Name, File                    string
		Revoke                        bool
		Mtime                         int64
		Version                       *int64
		EmbeddedResource, LocalFolder json.RawMessage
	}
	if err := json.Unmarshal(read("policy-source/lifecycle.json"), &stages); err != nil || len(stages) != 6 {
		t.Fatalf("stages length %d: %v", len(stages), err)
	}
	var requests struct{ Cases []struct{ Body string } }
	if err := json.Unmarshal(read("policy-source/http.json"), &requests); err != nil {
		t.Fatal(err)
	}
	var request authz.Request
	if err := json.Unmarshal([]byte(requests.Cases[0].Body), &request); err != nil {
		t.Fatal(err)
	}
	request.Context.AccessTime = 1781000000000
	original := read("base-plugin/policies.json")
	for _, embedded := range []bool{true, false} {
		t.Run(fmt.Sprintf("embedded=%t", embedded), func(t *testing.T) {
			dir := t.TempDir()
			cfg := NamedFileConfig{Directory: dir, Service: "gpdb_dev", AppType: "worker", Embedded: embedded}
			for from, to := range map[string]string{"roles.json": "gpdb_dev_roles.json", "tags.json": "worker_gpdb_dev_tag.json", "users.json": "gpdb_dev_userstore.json"} {
				if err := os.WriteFile(filepath.Join(dir, to), read("base-plugin/"+from), 0600); err != nil {
					t.Fatal(err)
				}
			}
			store, err := policystore.New(cfg.Service)
			if err != nil {
				t.Fatal(err)
			}
			loader := NewNamedFiles(store, "", cfg)
			for _, step := range stages {
				path := filepath.Join(dir, step.File)
				if step.Version == nil {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				} else {
					raw := original
					if step.Revoke {
						raw = bytes.ReplaceAll(raw, []byte(`"res-user"`), []byte(`"revoked-user"`))
					}
					var doc map[string]json.RawMessage
					if err := json.Unmarshal(raw, &doc); err != nil {
						t.Fatal(err)
					}
					doc["policyVersion"] = json.RawMessage(fmt.Sprint(*step.Version))
					updated, err := json.Marshal(doc)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, updated, 0600); err != nil {
						t.Fatal(err)
					}
					stamp := time.UnixMilli(step.Mtime)
					if err := os.Chtimes(path, stamp, stamp); err != nil {
						t.Fatal(err)
					}
				}
				if err := loader.Refresh(t.Context()); err != nil {
					t.Fatalf("%s: %v", step.Name, err)
				}
				result, err := authz.Authorize(store.View(), cfg.Service, request)
				if err != nil {
					t.Fatal(err)
				}
				got, err := json.Marshal([]any{result.Decision, result.Permissions["select"].Access.Policy.ID})
				want := step.LocalFolder
				if embedded {
					want = step.EmbeddedResource
				}
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("%s got %s want %s: %v", step.Name, got, want, err)
				}
			}
		})
	}
}

func TestNamedFilesRangerSourceCases(t *testing.T) {
	directory := "../../oracle/policy-source/src/test/resources/admin.client"
	for _, embedded := range []bool{true, false} {
		for _, tc := range []struct {
			service, app string
			exists       bool
		}{
			{"dev_s3", "", true}, {"dev_s3", "s3proxy", true}, {"dev_hive", "hiveServer2", true},
			{"test_s3", "", false}, {"test_hive", "trino", false},
		} {
			t.Run(fmt.Sprintf("embedded=%t/%s/%s", embedded, tc.service, tc.app), func(t *testing.T) {
				source := NewNamedFiles(nil, "", NamedFileConfig{Directory: directory, Service: tc.service, AppType: tc.app, Embedded: embedded}).namedFiles
				for i := range source.files {
					f := &source.files[i]
					raw, err := source.updated(f, nil)
					if tc.exists != (err == nil && raw != nil) || !tc.exists && err == nil {
						t.Fatalf("%s read %q: %v", f.suffix, raw, err)
					}
					if tc.exists {
						if f.version == nil {
							t.Fatalf("fixture %s missing %s", f.suffix, f.versionKey)
						}
						if same, err := source.updated(f, f.version); err != nil || same != nil {
							t.Fatalf("same %s version: %s %v", f.suffix, same, err)
						}
					}
				}
			})
		}
	}
}

func TestNamedFileReload(t *testing.T) {
	for _, embedded := range []bool{true, false} {
		t.Run(fmt.Sprintf("embedded=%t", embedded), func(t *testing.T) {
			dir := t.TempDir()
			source := NewNamedFiles(nil, "", NamedFileConfig{Directory: dir, Service: "gp", Embedded: embedded}).namedFiles
			set := func(name string, version, mtime int64) {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"policyVersion":%d}`, version)), 0600); err != nil {
					t.Fatal(err)
				}
				ts := time.UnixMilli(mtime)
				if err := os.Chtimes(path, ts, ts); err != nil {
					t.Fatal(err)
				}
			}
			first := int64(7)
			set("greenplum_gp.json", first, 1000)
			f := &source.files[0]
			if raw, err := source.updated(f, nil); err != nil || !bytes.Contains(raw, []byte("7")) {
				t.Fatalf("Greenplum default appId: %s, %v", raw, err)
			}
			set("gp.json", 8, 1000)
			if got, err := source.updated(f, &first); err != nil || got != nil {
				t.Fatalf("unchanged mtime: %s %v", got, err)
			}
			set("gp.json", 8, 2000)
			got, err := source.updated(f, &first)
			if err != nil || embedded && got != nil || !embedded && !bytes.Contains(got, []byte("8")) {
				t.Fatalf("new mtime and version: %s %v", got, err)
			}
			explicit := filepath.Join(dir, "chosen.json")
			set("chosen.json", 10, 3000)
			override := NewNamedFiles(nil, "", NamedFileConfig{Directory: dir, Service: "gp", Policies: explicit}).namedFiles
			if got, err := override.updated(&override.files[0], nil); err != nil || !bytes.Contains(got, []byte("10")) {
				t.Fatalf("explicit override: %s %v", got, err)
			}
		})
	}
}
