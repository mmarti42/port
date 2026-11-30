package pdprest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

func TestRangerScriptLogHTTP(t *testing.T) {
	const dir = "../../testdata/greenplum/requestscripts/ctx-logging"
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var fixture struct {
		Cases []struct {
			Name, Path, Caller, Body string
			Expected                 struct {
				Status      int
				ContentType string
				JSON        any
			}
		}
	}
	if err := json.Unmarshal(read("http.json"), &fixture); err != nil {
		t.Fatal(err)
	}
	type event struct{ Level, Message string }
	policy := read("policies.json")
	original := slog.Default()
	defer slog.SetDefault(original)
	identity := regexp.MustCompile(`^(org\.mozilla\.javascript\.(?:NativeArray|NativeBoolean|NativeDate|JSFunction))@[0-9a-f]+$`)
	for _, locale := range []string{"en-US", "fr-FR", "zh-CN"} {
		var expected []event
		if err := json.Unmarshal(read("events."+locale+".json"), &expected); err != nil {
			t.Fatal(err)
		}
		options := policystore.Options{CacheFile: filepath.Join(t.TempDir(), "cache.json"), RhinoLocale: locale}
		for _, phase := range []string{"install", "restore"} {
			t.Run(locale+"/"+phase, func(t *testing.T) {
				store, err := policystore.NewWithOptions("gpdb_dev", options)
				if err != nil {
					t.Fatal(err)
				}
				if phase == "install" {
					err = store.Install(policy, nil)
				} else {
					err = store.RestoreCache()
				}
				if err != nil {
					t.Fatal(err)
				}
				h, err := New(store, "gpdb_dev", func(req *http.Request) string { return req.Header.Get("X-Test-Caller") }, map[string][]string{"gpdb_dev": {"delegate"}})
				if err != nil {
					t.Fatal(err)
				}
				var output bytes.Buffer
				slog.SetDefault(slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
				for _, tc := range fixture.Cases {
					req := httptest.NewRequest(http.MethodPost, tc.Path, strings.NewReader(tc.Body))
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("X-Test-Caller", tc.Caller)
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
					var body any
					if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || !reflect.DeepEqual(body, tc.Expected.JSON) || rec.Code != tc.Expected.Status || rec.Header().Get("Content-Type") != tc.Expected.ContentType {
						t.Errorf("%s: HTTP %d %s %s; want %d %s %+v", tc.Name, rec.Code, rec.Header().Get("Content-Type"), rec.Body, tc.Expected.Status, tc.Expected.ContentType, tc.Expected.JSON)
					}
				}
				decoder := json.NewDecoder(&output)
				identities := map[string]int{}
				var events []event
				for decoder.More() {
					var record struct{ Level, Msg, Logger string }
					if err := decoder.Decode(&record); err != nil {
						t.Fatal(err)
					}
					if record.Logger != "org.apache.ranger.plugin.policyengine.RangerRequestScriptEvaluator" {
						continue
					}
					if match := identity.FindStringSubmatch(record.Msg); match != nil {
						if _, found := identities[record.Msg]; !found {
							identities[record.Msg] = len(identities) + 1
						}
						record.Msg = fmt.Sprintf("%s@%d", match[1], identities[record.Msg])
					}
					events = append(events, event{record.Level, record.Msg})
				}
				if !reflect.DeepEqual(events, expected) {
					t.Errorf("got %#v; want %#v", events, expected)
				}
			})
		}
	}
}
