package userstoreretriever

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

type httpScenario struct {
	ID                  string
	Status, TokenStatus int
	Response, Token     string
	Config              map[string]json.RawMessage
	Expected            map[string]any
}

func writeTestConfig(t *testing.T, root string, fields map[string]json.RawMessage) string {
	t.Helper()
	fields["tokenUrl"], _ = json.Marshal(root + "/token")
	src, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(t.TempDir(), "synthetic.conf")
	if err := os.WriteFile(filename, []byte(base64.StdEncoding.EncodeToString(src)), 0600); err != nil {
		t.Fatal(err)
	}
	return filename
}

func TestJavaHTTPAndHashOrder(t *testing.T) {
	var corpus struct {
		Defaults     json.RawMessage
		Transport    []json.RawMessage
		SourceOrders []struct {
			Keys  []string
			Attrs attributes
		}
		RoleOrders []struct {
			Names []string
			Attrs attributes
		}
	}
	data, err := os.ReadFile("../../testdata/greenplum/userstore/transport.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	for _, override := range corpus.Transport {
		var defaults, fields map[string]json.RawMessage
		if err := json.Unmarshal(corpus.Defaults, &defaults); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(override, &fields); err != nil {
			t.Fatal(err)
		}
		for k, v := range fields {
			defaults[k] = v
		}
		input, _ := json.Marshal(defaults)
		var row httpScenario
		if err := json.Unmarshal(input, &row); err != nil {
			t.Fatal(err)
		}
		t.Run(row.ID, func(t *testing.T) {
			events := make(chan map[string]any, 2)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					form, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					events <- map[string]any{"content": r.Header.Get("Content-Type"), "form": string(form)}
					w.WriteHeader(row.TokenStatus)
					_, _ = io.WriteString(w, row.Token)
				} else {
					events <- map[string]any{"auth": r.Header.Get("Authorization")}
					w.WriteHeader(row.Status)
					_, _ = io.WriteString(w, row.Response)
				}
			}))
			cfg := writeTestConfig(t, server.URL, row.Config)
			r, err := New(nil, Environment{HTTPClient: server.Client()})
			if err != nil {
				t.Fatal(err)
			}
			attr, err := r.fromURL(context.Background(), server.URL+"/data", cfg, nil)
			server.Close()
			close(events)
			got := map[string]any{"valid": err == nil}
			for e := range events {
				for k, v := range e {
					got[k] = v
				}
			}
			if err == nil {
				b, _ := json.Marshal(attr)
				var untyped any
				if err := json.Unmarshal(b, &untyped); err != nil {
					t.Fatal(err)
				}
				got["attrs"] = untyped
			}
			if !reflect.DeepEqual(got, row.Expected) {
				t.Fatalf("Java %v, Go %v (%v)", row.Expected, got, err)
			}
		})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = io.WriteString(w, `{"access_token":"test"}`)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		rows := map[string]map[string][]string{"shared": {"collision": {name}, name: {name}}, name: {"only": {name}}}
		_ = json.NewEncoder(w).Encode(map[string]any{"body": rows})
	}))
	defer server.Close()
	token := writeTestConfig(t, server.URL, map[string]json.RawMessage{"headers": []byte("[]"), "params": []byte("[]")})
	for _, row := range corpus.SourceOrders {
		options := make(map[string]*string)
		for _, key := range row.Keys {
			endpoint := "/two"
			if strings.Contains(key, "Aa") || strings.Contains(key, "10") {
				endpoint = "/one"
			}
			value := "attrName=unused,userStoreURL=" + server.URL + endpoint + ",configFile=" + token
			options[key] = &value
		}
		source, err := New(options, Environment{HTTPClient: server.Client(), OptionOrder: row.Keys})
		if err != nil {
			t.Fatal(err)
		}
		doc, err := source.Refresh(context.Background(), 0)
		if err != nil || !reflect.DeepEqual(doc.UserAttrMapping, map[string]map[string]string(row.Attrs)) {
			t.Fatalf("%v: %v err=%v", row.Keys, doc, err)
		}
	}
	for _, row := range corpus.RoleOrders {
		roles := model.RangerRoles{}
		for _, name := range row.Names {
			roles.RangerRoles = append(roles.RangerRoles, model.Role{Name: name, Users: []model.RoleMember{{Name: "member"}}})
		}
		opts := "attrName=scope"
		r, err := New(map[string]*string{"retriever_1_role": &opts}, Environment{GetRolesIfUpdated: func(context.Context, int64, int64) (*model.RangerRoles, error) { return &roles, nil }})
		if err != nil {
			t.Fatal(err)
		}
		store, err := r.Refresh(context.Background(), 0)
		if err != nil || !reflect.DeepEqual(store.UserAttrMapping, map[string]map[string]string(row.Attrs)) {
			t.Fatalf("%v: %v err=%v", row.Names, store, err)
		}
	}
}
