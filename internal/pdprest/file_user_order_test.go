package pdprest

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/refresher"
)

type emailOrderRequest struct{ Name, Path, Caller, Body string }

type emailOrderPhase struct {
	Name      string
	Restore   bool
	Responses []struct {
		Name, ContentType string
		Status            int
		JSON              any
	}
}

func (phase emailOrderPhase) compareHTTP(t *testing.T, store *policystore.Store, name string, restore bool, cases []emailOrderRequest) int {
	t.Helper()
	if phase.Name != name || phase.Restore != restore || len(phase.Responses) != len(cases) {
		t.Fatalf("Java corpus mismatch for %s restore=%t", name, restore)
	}
	handler, err := New(store, "gpdb_dev", func(r *http.Request) string { return r.Header.Get("X-Probe-Caller") }, map[string][]string{"gpdb_dev": {"delegate"}})
	if err != nil {
		t.Fatal(err)
	}
	matches := 0
	for n, row := range cases {
		want := phase.Responses[n]
		if row.Name != want.Name {
			t.Fatalf("Java request mismatch: %q, want %q", row.Name, want.Name)
		}
		req := httptest.NewRequest(http.MethodPost, row.Path, strings.NewReader(row.Body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Probe-Caller", row.Caller)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		var got any
		if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil || res.Code != want.Status || res.Header().Get("Content-Type") != want.ContentType || !reflect.DeepEqual(got, want.JSON) {
			t.Errorf("%s restore=%t %s: got %d %s %s, want %d %s %v", name, restore, row.Name, res.Code, res.Header().Get("Content-Type"), res.Body.Bytes(), want.Status, want.ContentType, want.JSON)
			continue
		}
		matches++
	}
	return matches
}

func TestFileEmailOrderThroughEmbeddedHTTP(t *testing.T) {
	const base = "../../testdata/greenplum/file-user-order/"
	var inputs struct {
		Profiles []struct{ Name, Properties string }
		Cases    []emailOrderRequest
	}
	var java []emailOrderPhase
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(base + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if err := json.Unmarshal(read("cases.json"), &inputs); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(read("java-http.json"), &java); err != nil {
		t.Fatal(err)
	}
	matches, total := 0, 0
	for i, profile := range inputs.Profiles {
		dir := t.TempDir()
		path := filepath.Join(dir, "users.properties")
		policy := filepath.Join(dir, "policies.json")
		if err := os.WriteFile(path, []byte(profile.Properties), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(policy, bytes.ReplaceAll(read("policies.json"), []byte("{FILE}"), []byte(filepath.ToSlash(path))), 0600); err != nil {
			t.Fatal(err)
		}
		opts := policystore.Options{ConvertEmailToUsername: true, CacheFile: filepath.Join(dir, "cache.json")}
		for j, restore := range []bool{false, true} {
			store, err := policystore.NewWithOptions("gpdb_dev", opts)
			if err != nil {
				t.Fatal(err)
			}
			if restore {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := store.RestoreCache(); err != nil {
					t.Fatal(err)
				}
			}
			diag, err := refresher.NewLocal(store, dir).LoadFiles(context.Background(), policy, "", "", "")
			if err != nil || diag != nil {
				t.Fatalf("loading: %v / %v", diag, err)
			}
			matches += java[2*i+j].compareHTTP(t, store, profile.Name, restore, inputs.Cases)
			total += len(inputs.Cases)
		}
	}
	if total != 80 {
		t.Fatalf("only %d requests", total)
	}
	t.Logf("FILE_USER_ORDER_HTTP %d/%d full responses", matches, total)
}
