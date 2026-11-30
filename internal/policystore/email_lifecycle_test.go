package policystore_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/pdprest"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/refresher"
)

func TestJavaAdminEmailOriginsAcrossRefresh(t *testing.T) {
	const base = "../../testdata/greenplum/requestscripts/email-origins/"
	var suite struct {
		Stages []struct {
			ID, Status int
			Document   string
		}
		Cases []struct {
			Name, Path, Body string
			Stage            int
		}
	}
	readEmailFixture(t, base+"lifecycle.json", &suite)
	if len(suite.Stages) != 8 || len(suite.Cases) != 56 {
		t.Fatal("lifecycle coverage changed")
	}
	for _, mapped := range []bool{false, true} {
		t.Run(strconv.FormatBool(mapped), func(t *testing.T) {
			var expected []struct {
				Name   string
				Status int
				JSON   any
			}
			readEmailFixture(t, fmt.Sprintf("%sjava-lifecycle-%v.json", base, mapped), &expected)
			if len(expected) != 56 {
				t.Fatal("Java response count changed")
			}
			var document map[string]any
			readEmailFixture(t, base+"policies.json", &document)
			document["serviceDef"].(map[string]any)["contextEnrichers"] = []any{map[string]any{"name": "users", "enricher": "org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher", "enricherOptions": map[string]any{"userStoreRetrieverClassName": "org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever"}}}
			if mapped {
				document["serviceConfig"] = map[string]any{"ranger.plugins.conf.mapping.username.handler": "org.apache.ranger.ugsyncutil.transform.RegEx", "ranger.plugins.conf.mapping.username.regex": "s~^(.+)$~$1~", "ranger.plugins.conf.mapping.regex.separator": "~"}
			}
			policies, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			var stage atomic.Int32
			var known atomic.Int64
			known.Store(-1)
			admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				var body []byte
				switch {
				case strings.Contains(r.URL.Path, "policies/download"):
					if r.URL.Query().Get("lastKnownVersion") == "5" {
						w.WriteHeader(304)
						return
					}
					body = policies
				case strings.Contains(r.URL.Path, "roles/download"):
					if r.URL.Query().Get("lastKnownRoleVersion") == "4" {
						w.WriteHeader(304)
						return
					}
					body = []byte(`{"roleVersion":4,"rangerRoles":[]}`)
				case strings.Contains(r.URL.Path, "/xusers/"):
					version, _ := strconv.ParseInt(r.URL.Query().Get("lastKnownUserStoreVersion"), 10, 64)
					known.Store(version)
					current := suite.Stages[stage.Load()]
					if current.Status != 200 {
						w.WriteHeader(current.Status)
						return
					}
					body = []byte(current.Document)
				default:
					w.WriteHeader(304)
					return
				}
				_, _ = w.Write(body)
			}))
			defer admin.Close()
			cache := filepath.Join(t.TempDir(), "cache.json")
			opts := policystore.Options{ConvertEmailToUsername: true, NameTransformation: mapped, CacheFile: cache}
			store, err := policystore.NewWithOptions("gpdb_dev", opts)
			if err != nil {
				t.Fatal(err)
			}
			client, err := adminclient.New(adminclient.Config{BaseURL: admin.URL, ServiceName: "gpdb_dev", HTTPClient: admin.Client()})
			if err != nil {
				t.Fatal(err)
			}
			refresh := refresher.New(client, store)
			if err := refresh.Refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			if known.Load() != -1 {
				t.Fatal("initial Admin version not -1")
			}
			held := store.View()
			// The ordinary native API lacks the HTTP action's reference proof.
			var native authz.Request
			if err := json.Unmarshal([]byte(strings.Replace(suite.Cases[0].Body, `"action":true`, `"action":"true"`, 1)), &native); err != nil {
				t.Fatal(err)
			}
			nativeResult, err := authz.Authorize(held, "gpdb_dev", native)
			expectProductEvalDenial(t, nativeResult, err, 62000, 1)
			h, err := pdprest.New(store, "gpdb_dev", func(*http.Request) string { return "delegate" }, map[string][]string{"gpdb_dev": {"delegate"}})
			if err != nil {
				t.Fatal(err)
			}
			public := httptest.NewServer(h)
			defer public.Close()
			activeStage := 0
			lastVersion := int64(7)
			for i, row := range suite.Cases {
				if row.Stage != activeStage {
					stage.Store(int32(row.Stage))
					activeStage = row.Stage
					err := refresh.Refresh(context.Background())
					if row.Stage == 7 {
						if err == nil {
							t.Fatal("HTTP500 refresh diagnostic lost")
						}
					} else if err != nil {
						t.Fatal(err)
					}
					if known.Load() != lastVersion {
						t.Fatalf("stage %d requested user version %d, want %d", row.Stage, known.Load(), lastVersion)
					}
					if suite.Stages[row.Stage].Status == 200 {
						var packet struct{ UserStoreVersion int64 }
						if err := json.Unmarshal([]byte(suite.Stages[row.Stage].Document), &packet); err != nil {
							t.Fatal(err)
						}
						lastVersion = packet.UserStoreVersion
					}
					if store.View().AdminUserStoreVersion() != lastVersion {
						t.Fatal("source version changed on 304/error")
					}
					if err := store.InstallUpdate(held, policystore.Documents{UserStore: []byte(`{}`)}); !errors.Is(err, policystore.ErrGenerationChanged) {
						t.Fatalf("stale source overwritten: %v", err)
					}
				}
				response, err := http.Post(public.URL+row.Path, "application/json", strings.NewReader(row.Body))
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(response.Body)
				response.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				want := expected[i]
				if want.Name != row.Name || response.StatusCode != want.Status || response.Header.Get("Content-Type") != "application/json" {
					t.Fatalf("%s HTTP %d: %s", row.Name, response.StatusCode, body)
				}
				id := int64(62000)
				if strings.HasSuffix(row.Name, "/equals") {
					id = 62001
				}
				if strings.HasSuffix(row.Name, "/value") {
					id = 62002
				}
				if strings.HasSuffix(row.Name, "/multi") {
					var multi authz.MultiResult
					if err := json.Unmarshal(body, &multi); err != nil {
						t.Fatal(err)
					}
					if len(multi.Accesses) != 2 || multi.Decision != "DENY" {
						t.Fatalf("unexpected multi response %s", body)
					}
					for _, access := range multi.Accesses {
						expectProductEvalDenial(t, access, nil, id, 1)
					}
				} else {
					var access authz.Result
					if err := json.Unmarshal(body, &access); err != nil {
						t.Fatal(err)
					}
					expectProductEvalDenial(t, access, nil, id, 1)
					if strings.HasSuffix(row.Name, "/permissions-and-children") {
						for _, right := range []string{"select", "update"} {
							p := access.Permissions[right]
							if p.Access.Reason != access.Reason || len(p.SubResources) != 2 {
								t.Fatalf("missing scoped denial: %s", body)
							}
							for _, child := range p.SubResources {
								if child.Access.Decision != "DENY" || child.Access.Policy.ID != id || child.Access.Reason != access.Reason {
									t.Fatalf("missing child denial: %s", body)
								}
							}
						}
					}
				}
				// An old pinned View keeps its own UserStore reference metadata.
				pinned, err := held.Evaluate(model.AccessRequest{User: "alias@example.test", Action: "true", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "identity"}}, UserStringIdentity: model.FreshJavaString("alias@example.test"), ActionStringIdentity: model.JSONBooleanString(true)})
				if err != nil || pinned.IsAllowed || pinned.PolicyID != 62000 || pinned.Reason != "JavaScript execution is disabled" {
					t.Fatalf("held origin changed: %+v %v", pinned, err)
				}
			}
			// Final v12 has prefix before true in memory, but its persisted HashMap
			// places true first. The genuine Java model cache matrix proves this flip.
			restored, err := policystore.NewWithOptions("gpdb_dev", opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := restored.RestoreCache(); err != nil {
				t.Fatal(err)
			}
			result, err := restored.View().Evaluate(model.AccessRequest{User: "alias@example.test", Action: "true", AccessType: "select", Resource: model.AccessResource{Elements: map[string]string{"database": "identity"}}, UserStringIdentity: model.FreshJavaString("alias@example.test"), ActionStringIdentity: model.JSONBooleanString(true)})
			if err != nil || result.IsAllowed || result.PolicyID != 62000 || result.Reason != "JavaScript execution is disabled" {
				t.Fatalf("restored canonical key missing: %+v %v", result, err)
			}
			t.Log("56 HTTP script denials, source version polling, 304/500, held view and restore verified")
		})
	}
}

func readEmailFixture(t *testing.T, path string, dst any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := os.ReadFile(filepath.Join(filepath.Dir(path), "verification.json"))
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct{ Artifacts map[string]string }
	if err := json.Unmarshal(metadata, &receipt); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if want := receipt.Artifacts[filepath.Base(path)]; want == "" || want != hex.EncodeToString(sum[:]) {
		t.Fatalf("changed email fixture %s", path)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatal(err)
	}
}
