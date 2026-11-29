package authz

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/mmarti42/port/internal/audit"
	"github.com/mmarti42/port/internal/policystore"
)

func TestGreenplumAuditModes(t *testing.T) {
	read := func(name string, dst any) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("../../testdata/greenplum/audit/modes", name))
		if err != nil {
			t.Fatal(err)
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		if err := decoder.Decode(dst); err != nil {
			t.Fatal(err)
		}
	}
	var inputs struct {
		Snapshot map[string]json.RawMessage
		Profiles map[string]map[string]json.RawMessage
		Requests []Request
	}
	var golden map[string]map[string]struct {
		Response map[string]any
		Events   []map[string]any
	}
	read("inputs.json", &inputs)
	read("expected.json", &golden)
	if len(inputs.Profiles) != len(golden) || len(inputs.Requests) == 0 {
		t.Fatal("incomplete audit mode profiles")
	}
	for name, fields := range inputs.Profiles {
		t.Run(name, func(t *testing.T) {
			rows := golden[name]
			if len(rows) != len(inputs.Requests) {
				t.Fatal("missing Java results")
			}
			snapshot := maps.Clone(inputs.Snapshot)
			maps.Copy(snapshot, fields)
			raw, err := json.Marshal(snapshot)
			if err != nil {
				t.Fatal(err)
			}
			var log bytes.Buffer
			opts := policystore.Options{Audit: audit.NewFileSink(&log), CacheFile: filepath.Join(t.TempDir(), "cache.json")}
			for _, phase := range []string{"install", "cache"} {
				store, err := policystore.NewWithOptions("gpdb_dev", opts)
				if err != nil {
					t.Fatal(err)
				}
				if phase == "install" {
					err = store.InstallDocuments(policystore.Documents{Policies: raw})
				} else {
					err = store.RestoreCache()
				}
				if err != nil {
					t.Fatalf("%s: %v", phase, err)
				}
				for _, req := range inputs.Requests {
					t.Run(phase+"/"+req.RequestID, func(t *testing.T) {
						log.Reset()
						got, err := Authorize(store.View(), "gpdb_dev", req)
						if err != nil {
							t.Fatal(err)
						}
						data, err := json.Marshal(got)
						if err != nil {
							t.Fatal(err)
						}
						decoder := json.NewDecoder(bytes.NewReader(data))
						decoder.UseNumber()
						var response map[string]any
						if err := decoder.Decode(&response); err != nil {
							t.Fatal(err)
						}
						want := rows[req.RequestID]
						if !reflect.DeepEqual(response, want.Response) {
							t.Errorf("response %s, want %v", data, want.Response)
						}
						events := []map[string]any{}
						decoder = json.NewDecoder(&log)
						decoder.UseNumber()
						for decoder.More() {
							var event map[string]any
							if err := decoder.Decode(&event); err != nil {
								t.Fatal(err)
							}
							fields := map[string]any{}
							for _, key := range []string{"reqUser", "resource", "action", "result", "policy", "policy_version"} {
								if val, ok := event[key]; ok {
									fields[key] = val
								}
							}
							events = append(events, fields)
						}
						if !reflect.DeepEqual(events, want.Events) {
							t.Errorf("events %v, want %v", events, want.Events)
						}
					})
				}
			}
		})
	}
}
