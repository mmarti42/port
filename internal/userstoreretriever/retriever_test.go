package userstoreretriever

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/model"
)

func TestJavaMultiSourceCorpus(t *testing.T) {
	var fixture struct {
		model.RangerRoles
		File      string
		HTTPBody  json.RawMessage
		Scenarios []struct {
			ID                              string
			Null, SameInstance, SameVersion bool
			Attrs                           attributes
		}
	}
	b, err := os.ReadFile("../../testdata/greenplum/userstore/multisource.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	dataStatus, tokenStatus := 200, 200
	body := fixture.HTTPBody
	roleAvailable := true
	var transport sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		transport.Lock()
		defer transport.Unlock()
		switch r.URL.Path {
		case "/token":
			if r.Method != "POST" || r.Header.Get("Content-Type") != formContentType {
				t.Errorf("invalid token request")
			}
			if err := r.ParseForm(); err != nil || r.PostForm.Get("name") != "test only" {
				t.Errorf("bad form %v", r.PostForm)
			}
			w.WriteHeader(tokenStatus)
			_, _ = w.Write([]byte(`{"access_token":"synthetic-test-value"}`))
		case "/users":
			if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer synthetic-test-value" || r.Header.Get("Content-Type") != "text/plain" {
				t.Errorf("invalid user request")
			}
			w.WriteHeader(dataStatus)
			_, _ = w.Write(body)
		default:
			t.Errorf("unexpected URL %s", r.URL.Path)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	data := filepath.Join(dir, "source.properties")
	conf := filepath.Join(dir, "token.conf")
	if err := os.WriteFile(data, []byte(fixture.File), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{"tokenUrl": server.URL + "/token", "headers": []map[string]string{{"Content-Type": formContentType}}, "params": []map[string]string{{"grant_type": "client_credentials"}, {"name": "test only"}}}
	secrets, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte(base64.StdEncoding.EncodeToString(secrets)), 0600); err != nil {
		t.Fatal(err)
	}
	file := "attrName=common,dataFile=" + data
	url := "attrName=ignoredURLAttr,userStoreURL=" + server.URL + "/users,configFile=" + conf
	role := "attrName=team"
	tick := int64(100)
	newSource := func(args ...string) *Retriever {
		options := make(map[string]*string)
		var order []string
		for i := 0; i < len(args); i += 2 {
			k, v := args[i], args[i+1]
			options[k] = &v
			order = append(order, k)
		}
		r, err := New(options, Environment{HTTPClient: server.Client(), OptionOrder: order, Now: func() time.Time { tick++; return time.UnixMilli(tick) }, GetRolesIfUpdated: func(ctx context.Context, known, last int64) (*model.RangerRoles, error) {
			if last != 33 {
				t.Error("activation time not preserved")
			}
			if !roleAvailable {
				return nil, errors.New("role fixture unavailable")
			}
			if known == *fixture.RoleVersion {
				return nil, nil
			}
			return &fixture.RangerRoles, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	primary := newSource("retriever_01_api", file, "retriever_02_api", url, "retriever_03_role", role)
	if !primary.UsesRoles() {
		t.Fatal("missing role source")
	}
	var prev *model.RangerUserStore
	for _, step := range fixture.Scenarios {
		source, prior := primary, prev
		wantErr := false
		transport.Lock()
		switch step.ID {
		case "good", "unchanged-input":
		case "reverse-insertion":
			source, prior = newSource("retriever_03_role", role, "retriever_02_api", url, "retriever_01_api", file), nil
		case "swap-source-names":
			source, prior = newSource("retriever_01_api", url, "retriever_02_api", file, "retriever_03_role", role), nil
		case "roles-only":
			source, prior = newSource("retriever_03_role", role), nil
		case "data-http-503-after-good":
			dataStatus = 503
			wantErr = true
		case "data-http-503-cold":
			source, prior = newSource("retriever_01_api", file, "retriever_02_api", url), nil
			wantErr = true
		case "token-http-401-after-good":
			dataStatus, tokenStatus = 200, 401
			wantErr = true
		case "missing-file-after-good":
			tokenStatus = 200
			if err := os.Remove(data); err != nil {
				t.Fatal(err)
			}
		case "missing-file-only-cold":
			source, prior = newSource("retriever_01_api", file), nil
		case "roles-error-after-good":
			roleAvailable = false
			wantErr = true
		case "roles-error-cold":
			source, prior = newSource("retriever_03_role", role), nil
			wantErr = true
		case "wrong-scalar-after-good":
			roleAvailable = true
			body = []byte(`{"body":{"alice":{"badScalar":"NOT_A_LIST"}}}`)
			wantErr = true
		default:
			transport.Unlock()
			t.Fatalf("unmapped Java scenario %q", step.ID)
		}
		transport.Unlock()
		got, err := source.Refresh(context.Background(), 33)
		if (err != nil) != wantErr || (got == nil) != step.Null {
			t.Fatalf("%s: document=%+v err=%v", step.ID, got, err)
		}
		if got != nil {
			if (got == prior) != step.SameInstance || (prior != nil && *got.UserStoreVersion == *prior.UserStoreVersion) != step.SameVersion || !reflect.DeepEqual(got.UserAttrMapping, map[string]map[string]string(step.Attrs)) {
				t.Fatalf("%s: attrs=%v want %v, reused=%v", step.ID, got.UserAttrMapping, step.Attrs, got == prior)
			}
			if got.GroupAttrMapping != nil || got.UserGroupMapping != nil {
				t.Fatalf("%s: produced non-user attributes", step.ID)
			}
		}
		if source == primary {
			prev = got
		}
	}
}

func TestPropertiesClasspathAndDirectFile(t *testing.T) {
	classpath := t.TempDir()
	path := filepath.Join(classpath, "folder", "users.properties")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	data := []byte("# comment\r\n\\ user\\:1 : \\u00e9\\nend\r\nmulti=one\\\n  two\nraw=")
	data = append(data, 0xe9)
	data = append(data, []byte("\nbefore=yes\n")...)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	expected := attributes{" user:1": {"v": "é\nend"}, "multi": {"v": "onetwo"}, "raw": {"v": "é"}, "before": {"v": "yes"}}
	for _, file := range []string{"/folder/users.properties", "folder/users.properties", path} {
		row, err := fromFile(file, classpath, "v", nil)
		if err != nil || !reflect.DeepEqual(row, expected) {
			t.Fatalf("%s: %+v %v", file, row, err)
		}
	}
	if err := os.WriteFile(path, append(data, []byte("malformed=\\u123X\nafter=no\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	if row, err := fromFile(path, classpath, "v", nil); err != nil || len(row) != 0 {
		t.Fatalf("malformed file: %+v %v", row, err)
	}
}
