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

func TestFileEmailOrderThroughEmbeddedHTTP(t *testing.T) {
	const base = "../../testdata/greenplum/file-user-order/"
	var inputs struct {
		Profiles []struct{ Name, Properties string }
		Cases    []struct{ Name, Path, Caller, Body string }
	}
	var java []struct {
		Name      string
		Restore   bool
		Responses []struct {
			Name, ContentType string
			Status            int
			JSON              any
		}
	}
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
			expect := java[2*i+j]
			if expect.Name != profile.Name || expect.Restore != restore || len(expect.Responses) != len(inputs.Cases) {
				t.Fatal("Java corpus profile mismatch")
			}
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
			handler, err := New(store, "gpdb_dev", func(*http.Request) string { return "delegate" }, map[string][]string{"gpdb_dev": {"delegate"}})
			if err != nil {
				t.Fatal(err)
			}
			for n, row := range inputs.Cases {
				want := expect.Responses[n]
				if row.Name != want.Name {
					t.Fatal("Java request mismatch")
				}
				req := httptest.NewRequest(http.MethodPost, row.Path, strings.NewReader(row.Body))
				req.Header.Set("Content-Type", "application/json")
				res := httptest.NewRecorder()
				handler.ServeHTTP(res, req)
				total++
				var got any
				if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil || res.Code != want.Status || res.Header().Get("Content-Type") != want.ContentType || !reflect.DeepEqual(got, want.JSON) {
					t.Errorf("%s restore=%t %s: got %d %s, want %d %v", profile.Name, restore, row.Name, res.Code, res.Body.Bytes(), want.Status, want.JSON)
				} else {
					matches++
				}
			}
		}
	}
	if total != 80 {
		t.Fatalf("only %d requests", total)
	}
	t.Logf("FILE_USER_ORDER_HTTP %d/%d full responses", matches, total)
}
