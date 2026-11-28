package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/pdprest"
	"github.com/mmarti42/port/internal/policystore"
)

type profile struct {
	Name          string
	Options       struct{ NameTransformation, ConvertEmailToUsername bool }
	ServiceConfig map[string]*string
	UserStore     bool
}
type testCase struct{ Name, Path, Body string }
type observation struct {
	Name        string `json:"name"`
	Status      int    `json:"status"`
	JSON        any    `json:"json"`
	NativeError string `json:"nativeError,omitempty"`
}
type counts struct {
	Name          string `json:"name"`
	Cases         int    `json:"cases"`
	Exact         int    `json:"exact"`
	Diagnostics   int    `json:"diagnostics"`
	NativeUnknown int    `json:"nativeUnknown"`
	JavaDigest    string `json:"javaDigest"`
	GoDigest      string `json:"goDigest"`
}
type receipt struct {
	Artifacts  map[string]string
	Profiles   []counts
	DTOCorners struct {
		Cases  int
		Digest string
	}
	Jackson struct{ Version, CoreSHA256, DatabindSHA256 string }
}

func main() {
	data := flag.String("data", "/experiment/data", "input corpus")
	output := flag.String("output", "/results", "local observations")
	flag.Parse()
	must(os.MkdirAll(*output, 0755))
	var expected receipt
	read(filepath.Join(*data, "expected.json"), &expected)
	for file, digest := range expected.Artifacts {
		raw, err := os.ReadFile(filepath.Join(*data, file))
		must(err)
		if hash(raw) != digest {
			panic("changed input " + file)
		}
	}
	checkDecoder(filepath.Join(*output, "decoder-origins.json"), expected)
	var profiles []profile
	read(filepath.Join(*data, "profiles.json"), &profiles)
	var fixture struct{ Cases []testCase }
	read(filepath.Join(*data, "http.json"), &fixture)
	var base map[string]any
	read(filepath.Join(*data, "policies.json"), &base)
	if len(profiles) != len(expected.Profiles) {
		panic("profile count changed")
	}
	var summaries []counts
	total, exact, diagnostics, nativeUnknown := 0, 0, 0, 0
	for i, p := range profiles {
		var document map[string]any
		encoded, err := json.Marshal(base)
		must(err)
		must(json.Unmarshal(encoded, &document))
		document["serviceConfig"] = p.ServiceConfig
		if p.UserStore {
			document["serviceDef"].(map[string]any)["contextEnrichers"] = []any{map[string]any{
				"name": "users", "enricher": "org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher",
				"enricherOptions": map[string]any{"userStoreRetrieverClassName": "org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever"},
			}}
		}
		encoded, err = json.Marshal(document)
		must(err)
		store, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{NameTransformation: p.Options.NameTransformation, ConvertEmailToUsername: p.Options.ConvertEmailToUsername})
		must(err)
		docs := policystore.Documents{Policies: encoded}
		if p.UserStore {
			docs.UserStore, err = os.ReadFile(filepath.Join(*data, "users.json"))
			must(err)
		}
		must(store.InstallDocuments(docs))
		handler, err := pdprest.New(store, "gpdb_dev", func(*http.Request) string { return "delegate" }, map[string][]string{"gpdb_dev": {"delegate"}})
		must(err)
		server := httptest.NewServer(handler)
		var goRows []observation
		for _, test := range fixture.Cases {
			response, err := http.Post(server.URL+test.Path, "application/json", bytes.NewBufferString(test.Body))
			must(err)
			body, err := io.ReadAll(response.Body)
			must(response.Body.Close())
			must(err)
			row := observation{Name: test.Name, Status: response.StatusCode}
			must(json.Unmarshal(body, &row.JSON))
			// Replay the same scalar coercions through the ordinary Go API.
			// No Java identity metadata is supplied or invented.
			row.NativeError = nativeError(store, test)
			goRows = append(goRows, row)
		}
		server.Close()
		write(filepath.Join(*output, "go-"+p.Name+".json"), goRows)
		var java []observation
		read(filepath.Join(*output, "java-"+p.Name+".json"), &java)
		if len(java) != len(goRows) {
			panic("different case count " + p.Name)
		}
		got := counts{Name: p.Name, Cases: len(java), JavaDigest: digestHTTP(java), GoDigest: digestHTTP(goRows)}
		for j, ref := range java {
			row := goRows[j]
			if strings.Contains(row.NativeError, "independent Java strings have indistinguishable reference identities") {
				got.NativeUnknown++
			}
			if ref.Name != row.Name {
				panic("different case order")
			}
			if ref.Status == row.Status && reflect.DeepEqual(ref.JSON, row.JSON) {
				got.Exact++
			} else if ref.Status == 200 && row.Status == 500 && strings.Contains(row.NativeError, "independent Java strings have indistinguishable reference identities") {
				got.Diagnostics++
			} else {
				panic(fmt.Sprintf("unclassified difference %s/%s: Java=%d %v Go=%d %v error=%s", p.Name, row.Name, ref.Status, ref.JSON, row.Status, row.JSON, row.NativeError))
			}
		}
		if got != expected.Profiles[i] {
			panic(fmt.Sprintf("profile changed: expected %+v, observed %+v", expected.Profiles[i], got))
		}
		summaries = append(summaries, got)
		total += got.Cases
		exact += got.Exact
		diagnostics += got.Diagnostics
		nativeUnknown += got.NativeUnknown
		fmt.Printf("%-15s %d exact + %d HTTP diagnostics / %d; %d native unknown controls\n", p.Name, got.Exact, got.Diagnostics, got.Cases, got.NativeUnknown)
	}
	write(filepath.Join(*output, "summary.json"), summaries)
	if total != 621 || exact != 621 || diagnostics != 0 || nativeUnknown != 102 {
		panic("total profile changed")
	}
	fmt.Printf("HTTP string identity: %d observations, %d complete matches, %d HTTP diagnostics; %d native unknown controls\n", total, exact, diagnostics, nativeUnknown)
	verifyDTOCorners(*data, *output, base, expected.DTOCorners.Cases, expected.DTOCorners.Digest)
}

func verifyDTOCorners(data, output string, policies map[string]any, count int, digest string) {
	var fixture struct{ Cases []testCase }
	read(filepath.Join(data, "dto-corners.json"), &fixture)
	var java []observation
	read(filepath.Join(output, "java-dto-corners.json"), &java)
	store, err := policystore.New("gpdb_dev")
	must(err)
	raw, err := json.Marshal(policies)
	must(err)
	must(store.Install(raw, nil))
	handler, err := pdprest.New(store, "gpdb_dev", func(*http.Request) string { return "delegate" }, map[string][]string{"gpdb_dev": {"delegate"}})
	must(err)
	server := httptest.NewServer(handler)
	defer server.Close()
	var rows []observation
	for _, test := range fixture.Cases {
		response, err := http.Post(server.URL+test.Path, "application/json", strings.NewReader(test.Body))
		must(err)
		body, err := io.ReadAll(response.Body)
		must(response.Body.Close())
		must(err)
		row := observation{Name: test.Name, Status: response.StatusCode}
		must(json.Unmarshal(body, &row.JSON))
		rows = append(rows, row)
	}
	write(filepath.Join(output, "go-dto-corners.json"), rows)
	if len(rows) != 8 || len(java) != count || count != 8 || digestHTTP(rows) != digest || digestHTTP(java) != digest {
		panic(fmt.Sprintf("DTO corner mismatch: Java %s Go %s expected %s", digestHTTP(java), digestHTTP(rows), digest))
	}
	fmt.Printf("DTO origins: %d complete Java/Go HTTP matches\n", len(rows))
}

// The corpus uses scalar name/action fields only. This mirrors their actual
// HTTP binding before invoking the public native API, retaining null/omission.
func nativeError(store *policystore.Store, test testCase) string {
	decoder := json.NewDecoder(strings.NewReader(test.Body))
	decoder.UseNumber()
	var wire map[string]any
	must(decoder.Decode(&wire))
	coerce := func(object map[string]any, key string) {
		switch value := object[key].(type) {
		case bool:
			object[key] = fmt.Sprint(value)
		case json.Number:
			object[key] = value.String()
		}
	}
	if user, ok := wire["user"].(map[string]any); ok {
		coerce(user, "name")
	}
	if access, ok := wire["access"].(map[string]any); ok {
		coerce(access, "action")
	}
	if accesses, ok := wire["accesses"].([]any); ok {
		for _, value := range accesses {
			if access, ok := value.(map[string]any); ok {
				coerce(access, "action")
			}
		}
	}
	raw, err := json.Marshal(wire)
	must(err)
	if strings.HasSuffix(test.Path, "/authorizeMulti") {
		var req authz.MultiRequest
		must(json.Unmarshal(raw, &req))
		_, err = authz.AuthorizeMulti(store.View(), "gpdb_dev", req)
	} else {
		var req authz.Request
		must(json.Unmarshal(raw, &req))
		_, err = authz.Authorize(store.View(), "gpdb_dev", req)
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func digestHTTP(rows []observation) string {
	// Canonical JSON includes the complete public response, status and case
	// name. Internal errors, log messages and JSON key order are excluded.
	clean := make([]observation, len(rows))
	copy(clean, rows)
	for i := range clean {
		clean[i].NativeError = ""
	}
	raw, err := json.Marshal(clean)
	must(err)
	return hash(raw)
}
func checkDecoder(path string, expected receipt) {
	var decoded struct {
		JacksonDatabind, JacksonCore string
		Libraries                    []struct{ Class, SHA256 string }
		Scalars                      []struct {
			JSON                                            string
			SameAcrossParses, CanonicalTrue, CanonicalFalse bool
		}
	}
	read(path, &decoded)
	if decoded.JacksonDatabind != expected.Jackson.Version || decoded.JacksonCore != expected.Jackson.Version {
		panic("Jackson version changed")
	}
	for _, library := range decoded.Libraries {
		want := expected.Jackson.DatabindSHA256
		if library.Class == "com.fasterxml.jackson.core.JsonParser" {
			want = expected.Jackson.CoreSHA256
		}
		if library.SHA256 != want {
			panic("Jackson jar changed")
		}
	}
	if len(decoded.Libraries) != 3 {
		panic("missing decoder fingerprints")
	}
	for _, source := range []string{"true", "false"} {
		found := false
		for _, value := range decoded.Scalars {
			if value.JSON == source {
				found = true
				if !value.SameAcrossParses || source == "true" && !value.CanonicalTrue || source == "false" && !value.CanonicalFalse {
					panic("Boolean token strings are no longer canonical")
				}
			}
		}
		if !found {
			panic("missing Boolean probe")
		}
	}
}
func hash(raw []byte) string { value := sha256.Sum256(raw); return hex.EncodeToString(value[:]) }
func read(path string, dst any) {
	raw, err := os.ReadFile(path)
	must(err)
	must(json.Unmarshal(raw, dst))
}
func write(path string, value any) {
	raw, err := json.MarshalIndent(value, "", "  ")
	must(err)
	must(os.WriteFile(path, append(raw, '\n'), 0600))
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
