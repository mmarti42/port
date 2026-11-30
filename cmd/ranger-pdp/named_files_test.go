package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// The same observations run against RangerEmbeddedAuthorizer and its two
// policy sources in oracle/policy-source/verify-http.
func TestNamedFilesGreenplumHTTP(t *testing.T) {
	var fixture struct {
		Cases []struct {
			Name, Body string
			Expected   struct{ JSON any }
		}
	}
	data, err := os.ReadFile("../../testdata/greenplum/policy-source/http.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &fixture); err != nil || len(fixture.Cases) != 3 {
		t.Fatalf("fixture: %v, %d cases", err, len(fixture.Cases))
	}
	for _, flag := range []string{"-local-policy-dir", "-embedded-policy-dir"} {
		t.Run(flag, func(t *testing.T) {
			dir := t.TempDir()
			for from, to := range map[string]string{
				"policies.json": "worker_gpdb_dev.json", "roles.json": "gpdb_dev_roles.json",
				"tags.json": "worker_gpdb_dev_tag.json", "users.json": "gpdb_dev_userstore.json",
			} {
				b, err := os.ReadFile("../../testdata/greenplum/base-plugin/" + from)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, to), b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			base, _ := startAuditPDP(t, "", "", flag, dir, "-app-type", "worker", "-refresh", "20ms")
			for _, c := range fixture.Cases {
				var got any
				if err := json.Unmarshal(postAuditPDP(t, base, []byte(c.Body)), &got); err != nil || !reflect.DeepEqual(got, c.Expected.JSON) {
					t.Fatalf("%s: got %#v, want %#v, err %v", c.Name, got, c.Expected.JSON, err)
				}
			}
			path := filepath.Join(dir, "worker_gpdb_dev.json")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var policy map[string]json.RawMessage
			if err := json.Unmarshal(bytes.ReplaceAll(b, []byte(`"res-user"`), []byte(`"revoked-user"`)), &policy); err != nil {
				t.Fatal(err)
			}
			policy["policyVersion"] = json.RawMessage("2")
			b, err = json.Marshal(policy)
			if err != nil {
				t.Fatal(err)
			}
			path = filepath.Join(dir, "gpdb_dev.json")
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			stamp := time.Now().Add(time.Second)
			if err := os.Chtimes(path, stamp, stamp); err != nil {
				t.Fatal(err)
			}
			var response struct{ Decision string }
			limit := time.Now().Add(3 * time.Second)
			if flag == "-embedded-policy-dir" {
				// Let several refreshes see the new file before the final assertion.
				time.Sleep(100 * time.Millisecond)
			}
			for {
				if err := json.Unmarshal(postAuditPDP(t, base, []byte(fixture.Cases[0].Body)), &response); err != nil {
					t.Fatal(err)
				}
				if flag == "-embedded-policy-dir" {
					if response.Decision != "ALLOW" {
						t.Fatalf("embedded document replaced: %s", response.Decision)
					}
					break
				}
				if response.Decision == "DENY" {
					break
				}
				if time.Now().After(limit) {
					t.Fatalf("local policy reload: %s", response.Decision)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}
