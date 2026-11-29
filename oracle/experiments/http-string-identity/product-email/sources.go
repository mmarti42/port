package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/refresher"
	"github.com/mmarti42/port/internal/userstoreretriever"
)

// Drive the real source configuration with the same data as EmailSourceProfiles.
func actualMultiSource(data string, p profile, dir string) *policystore.Store {
	const roles = `{"roleVersion":4,"rangerRoles":[{"name":"_emailAddress.alias@example.test","users":[{"name":"true"}]}]}`
	var offline atomic.Bool
	var tokenCalls, sourceCalls, roleCalls atomic.Int32
	var policyBytes []byte
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/policies/download/") || strings.Contains(r.URL.Path, "/secure/policies/download/"):
			w.Write(policyBytes)
		case strings.Contains(r.URL.Path, "/roles/download/") || strings.Contains(r.URL.Path, "/roles/secure/download/"):
			roleCalls.Add(1)
			fmt.Fprint(w, roles)
		case r.URL.Path == "/token":
			tokenCalls.Add(1)
			fmt.Fprint(w, `{"access_token":"local-probe"}`)
		case r.URL.Path == "/attributes":
			sourceCalls.Add(1)
			if offline.Load() {
				w.WriteHeader(503)
				return
			}
			prefix := ""
			if p.Prior {
				prefix = `"aaa":{"some":["true"]},`
			}
			fmt.Fprint(w, `{"body":{`+prefix+`"true":{"_emailAddress":["alias@example.test"]},"false":{"_emailAddress":["false@example.test"]},"1":{"_emailAddress":["one@example.test"]}}}`)
		default:
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer api.Close()
	policyFile, roleFile := filepath.Join(dir, "policies.json"), filepath.Join(dir, "roles.json")
	props := filepath.Join(dir, "users.properties")
	options := map[string]string{"userStoreRetrieverClassName": userstoreretriever.ClassName}
	switch p.Mode {
	case "multi-file":
		must(os.WriteFile(props, []byte("true=alias@example.test\nfalse=false@example.test\n1=one@example.test\n"), 0600))
		options["retriever_01_api"] = "attrName=_emailAddress,dataFile=" + props
	case "multi-role":
		options["retriever_01_role"] = "attrName=_emailAddress"
	case "multi-url":
		tokenFile := filepath.Join(dir, "token.conf")
		config := `{"tokenUrl":"` + api.URL + `/token","headers":[],"params":[]}`
		must(os.WriteFile(tokenFile, []byte(base64.StdEncoding.EncodeToString([]byte(config))), 0600))
		options["retriever_01_api"] = "attrName=unused,userStoreURL=" + api.URL + "/attributes,configFile=" + tokenFile
	default:
		panic(p.Mode)
	}
	var policies map[string]any
	read(filepath.Join(data, "policies.json"), &policies)
	policies["serviceDef"].(map[string]any)["contextEnrichers"] = []any{map[string]any{"name": "users", "enricher": "org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher", "enricherOptions": options}}
	var err error
	policyBytes, err = json.Marshal(policies)
	must(err)
	must(os.WriteFile(policyFile, policyBytes, 0600))
	must(os.WriteFile(roleFile, []byte(roles), 0600))
	settings := policystore.Options{ConvertEmailToUsername: true, DisableUserStoreStringDedup: !p.Dedup, CacheFile: filepath.Join(dir, "cache.json")}
	store, err := policystore.NewWithOptions("gpdb_dev", settings)
	must(err)
	load := func(store *policystore.Store) error {
		if p.Mode == "multi-role" {
			client, err := adminclient.New(adminclient.Config{BaseURL: api.URL, ServiceName: "gpdb_dev"})
			must(err)
			return refresher.New(client, store).Refresh(context.Background())
		}
		diagnostic, fatal := refresher.NewLocal(store, dir).LoadFiles(context.Background(), policyFile, roleFile, "", "")
		must(fatal)
		return diagnostic
	}
	must(load(store))
	if p.Restore {
		if p.Mode == "multi-file" {
			must(os.Remove(props))
		}
		offline.Store(true)
		store, err = policystore.NewWithOptions("gpdb_dev", settings)
		must(err)
		must(store.RestoreCache())
		err = load(store)
		if p.Mode == "multi-url" {
			if err == nil || !strings.Contains(err.Error(), "503") {
				panic(fmt.Sprintf("expected HTTP 503 from restored URL, got %v", err))
			}
		} else {
			must(err)
		}
	}
	if p.Mode == "multi-role" && roleCalls.Load() < 1 {
		panic("role endpoint not used")
	}
	if p.Mode == "multi-url" && (tokenCalls.Load() < 1 || tokenCalls.Load() != sourceCalls.Load()) {
		panic("URL retriever not used")
	}
	return store
}
