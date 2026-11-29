package policystore_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/pdprest"
	"github.com/mmarti42/port/internal/policystore"
)

// The actual Java authorizer is run with separately decoded strings, with
// explicit shared Java references, and with new String(value) for every field.
// Equal text therefore cannot supply the missing identity of two fields.
func TestJavaStringReferenceIdentity(t *testing.T) {
	const base = "../../testdata/greenplum/requestscripts/string-identities/"
	var receipt struct{ Artifacts map[string]string }
	metadata, err := os.ReadFile(base + "verification.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(metadata, &receipt); err != nil {
		t.Fatal(err)
	}
	read := func(name string, dst any) {
		t.Helper()
		data, err := os.ReadFile(base + name)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if digest := receipt.Artifacts[name]; digest == "" || hex.EncodeToString(sum[:]) != digest {
			t.Fatalf("%s fixture hash changed", name)
		}
		if err := json.Unmarshal(data, dst); err != nil {
			t.Fatal(err)
		}
	}
	var cases []struct {
		Name, InstallDiagnostic, RuntimeDiagnostic string
		Request                                    json.RawMessage
	}
	var document map[string]json.RawMessage
	var policies []json.RawMessage
	var java []struct {
		Mode, Name                       string
		JavaUserActionIdentityBeforeCall bool
		Result                           json.RawMessage
	}
	var httpJava []struct {
		Name   string
		Status int
		JSON   json.RawMessage
	}
	var httpManifest struct{ Cases []struct{ Name, Body string } }
	read("cases.json", &cases)
	read("policies.json", &document)
	read("java-native.json", &java)
	read("java-http.json", &httpJava)
	read("http.json", &httpManifest)
	if err := json.Unmarshal(document["policies"], &policies); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 32 || len(policies) != 32 || len(java) != 96 || len(httpJava) != 32 || len(httpManifest.Cases) != 32 {
		t.Fatal("string-reference corpus changed")
	}
	for i, row := range httpManifest.Cases {
		var native, wire any
		if err := json.Unmarshal(cases[i].Request, &native); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(row.Body), &wire); err != nil {
			t.Fatal(err)
		}
		if row.Name != cases[i].Name || !reflect.DeepEqual(native, wire) {
			t.Fatalf("Java/native requests differ for %s", row.Name)
		}
	}
	observed := map[string]map[string]json.RawMessage{}
	for _, row := range java {
		if observed[row.Name] == nil {
			observed[row.Name] = map[string]json.RawMessage{}
		}
		observed[row.Name][row.Mode] = row.Result
		if row.JavaUserActionIdentityBeforeCall != (row.Mode == "shared") {
			t.Fatalf("Java construction did not preserve %s", row.Mode)
		}
	}
	// The paired real Java counterexample is permanent. No native inference
	// may turn same text in user and action into a fixed boolean identity.
	for _, name := range []string{"different user action", "different user action inside function", "array different user action", "object different user action"} {
		var shared, distinct map[string]any
		if err := json.Unmarshal(observed[name]["shared"], &shared); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(observed[name]["distinct"], &distinct); err != nil {
			t.Fatal(err)
		}
		if shared["decision"] != "ALLOW" || distinct["decision"] != "DENY" {
			t.Fatal("lost real Java reference counterexample")
		}
	}
	exact, install, runtime, httpExact := 0, 0, 0, 0
	nativeModes := 0
	strict := os.Getenv("GP6_STRICT_ACCEPTANCE") == "1"
	for i, row := range cases {
		t.Run(row.Name, func(t *testing.T) {
			wire := httpJava[i]
			if wire.Name != row.Name || wire.Status != http.StatusOK {
				t.Fatalf("unexpected Java HTTP observation for %q: %+v", row.Name, wire)
			}
			single := maps.Clone(document)
			var err error
			single["policies"], err = json.Marshal([]json.RawMessage{policies[i]})
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := json.Marshal(single)
			if err != nil {
				t.Fatal(err)
			}
			store, err := policystore.New("gpdb_dev")
			if err != nil {
				t.Fatal(err)
			}
			err = store.Install(snapshot, nil)
			if row.InstallDiagnostic != "" {
				install++
				if err == nil || !strings.Contains(err.Error(), row.InstallDiagnostic) {
					t.Fatalf("want install diagnostic %q, got %v", row.InstallDiagnostic, err)
				}
				if strict {
					t.Errorf("STRICT_MISMATCH %s: Ranger returned HTTP %d %s; Go could not install the policy: %v", row.Name, wire.Status, wire.JSON, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var request authz.Request
			if err := json.Unmarshal(row.Request, &request); err != nil {
				t.Fatal(err)
			}
			owned, err := authz.DecodeNativeRequest(row.Request)
			if err != nil {
				t.Fatal(err)
			}
			// Mirror precisely the three pre-call constructors in
			// StringsIdentityOracle. Keep the plain Go DTO control below.
			shared := authz.NativeStrings{Action: owned.UserName(), AdditionalInfo: map[string]authz.NativeString{}}
			distinct := authz.NativeStrings{
				UserName: authz.NewNativeString(request.User.Name), Action: authz.NewNativeString(request.Access.Action),
				AdditionalInfo: map[string]authz.NativeString{},
			}
			for k, value := range request.Context.AdditionalInfo {
				if s, ok := value.(string); ok {
					distinct.AdditionalInfo[k] = authz.NewNativeString(s)
					if s == request.User.Name {
						shared.AdditionalInfo[k] = owned.UserName()
					}
				}
			}
			for mode, input := range map[string]authz.NativeRequest{"json": owned, "shared": owned.WithStrings(shared), "distinct": owned.WithStrings(distinct)} {
				result, err := input.Authorize(store.View(), "gpdb_dev")
				if err != nil {
					t.Fatalf("%s: %v", mode, err)
				}
				assertStringIdentityJSON(t, result, observed[row.Name][mode])
				nativeModes++
			}
			result, err := authz.Authorize(store.View(), "gpdb_dev", request)
			if row.RuntimeDiagnostic != "" {
				runtime++
				if err == nil || !strings.Contains(err.Error(), row.RuntimeDiagnostic) || result.Decision == "ALLOW" {
					t.Fatalf("want runtime diagnostic %q, got %+v %v", row.RuntimeDiagnostic, result, err)
				}
			} else {
				exact++
				if err != nil {
					t.Fatal(err)
				}
				for _, mode := range []string{"json", "shared", "distinct"} {
					assertStringIdentityJSON(t, result, observed[row.Name][mode])
				}
			}
			handler, err := pdprest.New(store, "gpdb_dev", func(*http.Request) string { return "delegate" }, map[string][]string{"gpdb_dev": {"delegate"}})
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(handler)
			defer server.Close()
			response, err := http.Post(server.URL+"/authz/v1/authorize", "application/json", bytes.NewReader(row.Request))
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != wire.Status {
				t.Fatalf("HTTP mismatch %d %s", response.StatusCode, body)
			}
			var decoded any
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatal(err)
			}
			assertStringIdentityJSON(t, decoded, wire.JSON)
			httpExact++
		})
	}
	if exact != 24 || install != 0 || runtime != 8 || httpExact != 32 {
		t.Fatalf("want native 24 exact + 8 runtime and HTTP 32 exact, got %d/%d/%d/%d", exact, install, runtime, httpExact)
	}
	if nativeModes != 96 {
		t.Fatalf("matched %d of 96 equivalent native constructions", nativeModes)
	}
	t.Logf("Equivalent native String constructions: %d complete Java/Go responses", nativeModes)
	t.Logf("String references: %d complete native/HTTP pairs, %d install and %d runtime diagnostics", exact, install, runtime)
}

func assertStringIdentityJSON(t *testing.T, actual any, expected json.RawMessage) {
	t.Helper()
	var want, got any
	data, err := json.Marshal(actual)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(expected, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Java/Go response differs\nJava: %s\nGo: %s", expected, data)
	}
}
