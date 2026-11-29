package authz

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/mmarti42/port/internal/audit"
	"github.com/mmarti42/port/internal/policystore"
)

type tagAuditCapture struct {
	events []audit.Event
	file   audit.Sink
}

func (s *tagAuditCapture) WriteAudit(event audit.Event) error {
	s.events = append(s.events, event)
	return s.file.WriteAudit(event)
}

func TestGreenplumTagAudit(t *testing.T) {
	t.Run("dedup", func(t *testing.T) { checkGreenplumTagAudit(t, true, "expected.json") })
	t.Run("no-dedup", func(t *testing.T) { checkGreenplumTagAudit(t, false, "expected-no-dedup.json") })
}

func checkGreenplumTagAudit(t *testing.T, dedup bool, expectedFile string) {
	dir := "../../testdata/greenplum"
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var requests []Request
	var golden []struct {
		Name, Resource string
		Result         json.RawMessage
		Policy         int64
		AccessResult   int
		Tags           []string
	}
	if err := json.Unmarshal(read("audit/tag-events/requests.json"), &requests); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(read("audit/tag-events/"+expectedFile), &golden); err != nil {
		t.Fatal(err)
	}
	if len(golden) != 10 || len(requests) != len(golden) {
		t.Fatal("incomplete tag audit fixture")
	}
	var snapshot map[string]json.RawMessage
	if err := json.Unmarshal(read("base-plugin/policies.json"), &snapshot); err != nil {
		t.Fatal(err)
	}
	snapshot["auditMode"] = json.RawMessage(`"audit-all"`)
	policies, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}

	sink := &tagAuditCapture{}
	opts := policystore.Options{Audit: sink, CacheFile: filepath.Join(t.TempDir(), "cache.json"), DisableUserStoreStringDedup: !dedup}
	for _, phase := range []string{"install", "cache"} {
		store, err := policystore.NewWithOptions("gpdb_dev", opts)
		if err != nil {
			t.Fatal(err)
		}
		if phase == "install" {
			err = store.InstallDocuments(policystore.Documents{Policies: policies, Tags: read("audit/tag-events/tags.json"), Roles: read("base-plugin/roles.json"), UserStore: read("base-plugin/users.json")})
		} else {
			err = store.RestoreCache()
		}
		if err != nil {
			t.Fatal(err)
		}
		for i, req := range requests {
			want := golden[i]
			slices.Sort(want.Tags)
			t.Run(phase+"/"+want.Name, func(t *testing.T) {
				sink.events = nil
				file, err := os.CreateTemp(t.TempDir(), "events-*.jsonl")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { file.Close() })
				sink.file = audit.NewFileSink(file)
				got, err := Authorize(store.View(), "gpdb_dev", req)
				if err != nil {
					t.Fatal(err)
				}
				data, err := json.Marshal(got)
				if err != nil {
					t.Fatal(err)
				}
				var result, expected any
				if err := json.Unmarshal(data, &result); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(want.Result, &expected); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(result, expected) {
					t.Fatalf("response %s, want %s", data, want.Result)
				}
				if len(sink.events) != 1 {
					t.Fatalf("got %d audit events", len(sink.events))
				}
				var delivered audit.Event
				data, err = os.ReadFile(file.Name())
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(data, &delivered); err != nil {
					t.Fatal(err)
				}
				for _, event := range []audit.Event{sink.events[0], delivered} {
					tags := slices.Clone(event.Tags)
					slices.Sort(tags)
					if tags == nil || !slices.Equal(tags, want.Tags) || event.Resource == nil || *event.Resource != want.Resource || event.Policy != want.Policy || event.Result != want.AccessResult {
						t.Fatalf("event policy=%d result=%d tags=%q, want policy=%d result=%d tags=%q", event.Policy, event.Result, tags, want.Policy, want.AccessResult, want.Tags)
					}
				}
			})
		}
	}
}
