package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditClusterNames(t *testing.T) {
	var matrix struct {
		Profiles []struct{ Name, Default string }
		Requests []struct {
			Name           string
			AdditionalInfo json.RawMessage
			Expected       *string
			FileExpected   *string
		}
	}
	data, err := os.ReadFile("../../testdata/greenplum/audit/cluster-names.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &matrix); err != nil {
		t.Fatal(err)
	}
	if len(matrix.Profiles) == 0 || len(matrix.Requests) == 0 {
		t.Fatal("empty audit cluster fixture")
	}
	policies := auditedSnapshot(t, "../../testdata/greenplum/requestprocessor/utf16_principals/policies.json")
	for _, profile := range matrix.Profiles {
		t.Run(profile.Name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			var options []string
			if profile.Name != "unset" {
				options = []string{"-cluster-name", profile.Default}
			}
			base, stop := startAuditPDP(t, policies, path, options...)
			for _, request := range matrix.Requests {
				body := fmt.Sprintf(`{"user":{"name":"x"},"access":{"resource":{"name":"database:users0"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev","accessTime":1738368000000,"additionalInfo":%s}}`, request.AdditionalInfo)
				var response struct{ Decision string }
				if err := json.Unmarshal(postAuditPDP(t, base, []byte(body)), &response); err != nil || response.Decision != "DENY" {
					t.Fatalf("%s decision %q, error %v", request.Name, response.Decision, err)
				}
			}
			stop()
			events, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			lines := bytes.Split(bytes.TrimSpace(events), []byte{'\n'})
			if len(lines) != len(matrix.Requests) {
				t.Fatalf("got %d audit events, want %d", len(lines), len(matrix.Requests))
			}
			for i, request := range matrix.Requests {
				var event struct {
					Cluster *string `json:"cluster_name"`
				}
				if err := json.Unmarshal(lines[i], &event); err != nil {
					t.Fatal(err)
				}
				want := profile.Default
				if request.Expected != nil {
					want = *request.Expected
				}
				if request.FileExpected != nil {
					want = *request.FileExpected
				}
				if event.Cluster == nil || *event.Cluster != want {
					t.Errorf("%s: want cluster_name %q, event %s", request.Name, want, lines[i])
				}
			}
		})
	}
}
