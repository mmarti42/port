package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/pdprest"
	"github.com/mmarti42/port/internal/policystore"
)

type profile struct {
	Mode                  string
	Dedup, Prior, Restore bool
}
type testCase struct{ Name, Path, Body string }
type observation struct {
	Name   string
	Status int
	JSON   any
}

func main() {
	data := flag.String("data", "/data", "reference policy inputs")
	results := flag.String("results", "/results", "fresh genuine Java observations")
	sources := flag.String("source-manifest", "", "source-profile manifest")
	fixtures := flag.String("fixtures", "", "optional lifecycle golden fixtures")
	gapsFile := flag.String("known-differences", "/product/known-differences.json", "named opaque cases from the reference comparison")
	materialized := flag.Bool("materialized-controls", false, "separately verify raw native documents with no source identity")
	flag.Parse()
	var reference struct{ Profiles map[string]profile }
	if *sources == "" {
		*sources = filepath.Join(*data, "../email-sources/expected.json")
	}
	read(*sources, &reference)
	var known map[string][]string
	read(*gapsFile, &known)
	matched, opaque, total := 0, 0, 0
	for name, p := range reference.Profiles {
		cache, err := os.MkdirTemp("", "email-native-")
		must(err)
		defer os.RemoveAll(cache)
		var store *policystore.Store
		if strings.HasPrefix(p.Mode, "multi-") && !*materialized {
			store = actualMultiSource(*data, p, cache)
		} else {
			store = materializedStore(*data, p, cache)
		}
		h, err := pdprest.New(store, "gpdb_dev", func(*http.Request) string { return "delegate" }, map[string][]string{"gpdb_dev": {"delegate"}})
		must(err)
		server := httptest.NewServer(h)
		var fixture struct{ Cases []testCase }
		read(filepath.Join(*results, name, "fixture.json"), &fixture)
		var java []struct {
			observation
			ContentType string
		}
		read(filepath.Join(*results, name, "java.json"), &java)
		if len(java) != 21 || len(fixture.Cases) != 21 {
			panic("source corpus changed")
		}
		var rows []observation
		profileExact, profileOpaque := 0, 0
		for i, test := range fixture.Cases {
			response, err := http.Post(server.URL+test.Path, "application/json", strings.NewReader(test.Body))
			must(err)
			body, err := io.ReadAll(response.Body)
			must(response.Body.Close())
			must(err)
			row := observation{Name: test.Name, Status: response.StatusCode}
			must(json.Unmarshal(body, &row.JSON))
			rows = append(rows, row)
			ref := java[i]
			if ref.ContentType != "application/json" || response.Header.Get("Content-Type") != ref.ContentType {
				panic(fmt.Sprintf("%s/%s content type Java=%q Go=%q", name, test.Name, ref.ContentType, response.Header.Get("Content-Type")))
			}
			if ref.Name != test.Name {
				panic("case order changed")
			}
			if ref.Status == row.Status && reflect.DeepEqual(ref.JSON, row.JSON) {
				profileExact++
			} else if *materialized && slices.Contains(known[name], test.Name) && strings.HasPrefix(p.Mode, "multi-") && row.Status == 500 &&
				reflect.DeepEqual(row.JSON, map[string]any{"code": "INTERNAL_SERVER_ERROR", "message": "Internal Server Error"}) &&
				strings.Contains(nativeError(store, test), "independent Java strings have indistinguishable reference identities") {
				profileOpaque++
				fmt.Printf("EMAIL_PRODUCT_DIFF %s/%s Java=%d Go=%d\n", name, test.Name, ref.Status, row.Status)
			} else {
				panic(fmt.Sprintf("%s/%s Java=%d %v Go=%d %v", name, test.Name, ref.Status, ref.JSON, row.Status, row.JSON))
			}
		}
		server.Close()
		output := "go.json"
		if *materialized {
			output = "go-materialized-controls.json"
		}
		write(filepath.Join(*results, name, output), rows)
		fmt.Printf("EMAIL_PRODUCT %-48s %d exact +%d opaque\n", name, profileExact, profileOpaque)
		matched += profileExact
		opaque += profileOpaque
		total += len(java)
	}
	if *materialized && opaque != 11 {
		panic(fmt.Sprintf("expected 11 opaque names compared with canonical HTTP Booleans, got %d", opaque))
	}
	if total != 315 || matched+opaque != total {
		panic(fmt.Sprintf("coverage changed %d/%d/%d", total, matched, opaque))
	}
	if *materialized {
		fmt.Printf("EMAIL_MATERIALIZED_CONTROL %d complete matches and %d verified unknown-origin diagnostics /%d\n", matched, opaque, total)
	} else {
		fmt.Printf("EMAIL_PRODUCT_TOTAL %d complete matches /%d, including 147 live MultiSource cases\n", matched, total)
	}
	if *fixtures != "" {
		for _, mode := range []string{"false", "true"} {
			var java []struct {
				observation
				ContentType string
			}
			var golden []observation
			read(filepath.Join(*results, "lifecycle-"+mode, "java.json"), &java)
			read(filepath.Join(*fixtures, "java-lifecycle-"+mode+".json"), &golden)
			if len(java) != 56 || len(golden) != len(java) {
				panic("fresh lifecycle Java no longer matches Go regression fixture: " + mode)
			}
			for i, row := range java {
				if row.ContentType != "application/json" || !reflect.DeepEqual(row.observation, golden[i]) {
					panic(fmt.Sprintf("lifecycle %s/%s differs from its reference", mode, row.Name))
				}
			}
		}
		fmt.Println("EMAIL_PRODUCT_LIFECYCLE 112 fresh Java HTTP responses equal the full-JSON Go regression fixtures")
	}
	if os.Getenv("GP6_STRICT_ACCEPTANCE") == "1" && opaque != 0 {
		fmt.Fprintf(os.Stderr, "strict acceptance requires zero differences; observed %d of %d\n", opaque, total)
		os.Exit(1)
	}
}

func userDocument(p profile) []byte {
	attrs := `"true":{"_emailAddress":"alias@example.test"},"false":{"_emailAddress":"false@example.test"},"1":{"_emailAddress":"one@example.test"}`
	if p.Prior {
		attrs = `"prefix":{"some":"true"},` + attrs
	}
	if p.Mode == "multi-url" && p.Prior {
		attrs = strings.Replace(attrs, `"prefix"`, `"aaa"`, 1)
	}
	if p.Mode == "multi-role" {
		attrs = `"true":{"_emailAddress":"alias@example.test"}`
	}
	return []byte(`{"userStoreVersion":7,"userAttrMapping":{` + attrs + `},"groupAttrMapping":{},"userGroupMapping":{}}`)
}

func nativeError(store *policystore.Store, test testCase) string {
	d := json.NewDecoder(strings.NewReader(test.Body))
	d.UseNumber()
	var wire map[string]any
	must(d.Decode(&wire))
	coerce := func(object map[string]any, key string) {
		switch value := object[key].(type) {
		case bool:
			object[key] = fmt.Sprint(value)
		case json.Number:
			object[key] = value.String()
		}
	}
	if u, ok := wire["user"].(map[string]any); ok {
		coerce(u, "name")
	}
	if a, ok := wire["access"].(map[string]any); ok {
		coerce(a, "action")
	}
	raw, err := json.Marshal(wire)
	must(err)
	var request authz.Request
	must(json.Unmarshal(raw, &request))
	_, err = authz.Authorize(store.View(), "gpdb_dev", request)
	if err != nil {
		return err.Error()
	}
	return ""
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
func read(path string, into any) {
	raw, err := os.ReadFile(path)
	must(err)
	must(json.Unmarshal(raw, into))
}
func write(path string, value any) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetIndent("", "  ")
	must(e.Encode(value))
	must(os.WriteFile(path, b.Bytes(), 0644))
}

func materializedStore(data string, p profile, cache string) *policystore.Store {
	var document map[string]any
	read(filepath.Join(data, "policies.json"), &document)
	retriever := "org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever"
	if strings.HasPrefix(p.Mode, "multi-") {
		retriever = "org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever"
	}
	document["serviceDef"].(map[string]any)["contextEnrichers"] = []any{map[string]any{"name": "users", "enricher": "org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher", "enricherOptions": map[string]any{"userStoreRetrieverClassName": retriever}}}
	policies, err := json.Marshal(document)
	must(err)
	opts := policystore.Options{ConvertEmailToUsername: true, DisableUserStoreStringDedup: !p.Dedup, CacheFile: filepath.Join(cache, "cache.json"), UserStoreFromAdmin: p.Mode == "admin"}
	store, err := policystore.NewWithOptions("gpdb_dev", opts)
	must(err)
	docs := policystore.Documents{Policies: policies}
	users := userDocument(p)
	if strings.HasPrefix(p.Mode, "multi-") {
		sources, err := store.View().UserStoreSources(policies)
		must(err)
		if len(sources) != 1 || sources[0].Key == "" {
			panic("missing opaque source")
		}
		docs.MultiUserStores = map[string]json.RawMessage{sources[0].Key: users}
	} else {
		docs.UserStore = users
		docs.MaterializedUserStore = p.Mode == "embedded"
	}
	must(store.InstallDocuments(docs))
	if p.Restore {
		if p.Mode == "multi-file" {
			for key := range docs.MultiUserStores {
				docs.MultiUserStores[key] = []byte(`{"userStoreVersion":8,"userAttrMapping":{}}`)
			}
			must(store.InstallDocuments(policystore.Documents{MultiUserStores: docs.MultiUserStores}))
		} else {
			store, err = policystore.NewWithOptions("gpdb_dev", opts)
			must(err)
			must(store.RestoreCache())
		}
	}
	return store
}
