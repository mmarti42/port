package adminclient

import (
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jcmturner/goidentity/v6"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/service"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

// scripts/test-kerberos.sh provides a disposable MIT KDC and two keytabs.
func TestMITKDCDownloads(t *testing.T) {
	dir := os.Getenv("RANGER_TEST_KDC")
	if dir == "" {
		t.Skip("run scripts/test-kerberos.sh inside the dev container")
	}
	kt, err := keytab.Load(filepath.Join(dir, "http.keytab"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var mu sync.Mutex
	admin := spnego.SPNEGOKRB5Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := goidentity.FromHTTPRequestContext(r)
		if user == nil || user.UserName() != "ranger-agent" || user.Domain() != "PDP.TEST" {
			http.Error(w, "incorrect principal", 403)
			return
		}
		var result map[string]any
		switch {
		case strings.Contains(r.URL.Path, "policies/download"):
			result = map[string]any{"serviceName": "gp", "policyVersion": 1, "serviceDef": map[string]any{"name": "greenplum", "resources": []any{}, "accessTypes": []any{}}, "policies": []any{}}
		case strings.Contains(r.URL.Path, "/roles/"):
			result = map[string]any{"serviceName": "gp", "roleVersion": 2}
		case strings.Contains(r.URL.Path, "/tags/"):
			result = map[string]any{"serviceName": "gp", "tagVersion": 3}
		case strings.Contains(r.URL.Path, "/xusers/"):
			result = map[string]any{"userStoreVersion": 4}
		default:
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		seen[r.URL.Path] = true
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(result)
	}), kt, service.DecodePAC(false), service.Logger(log.New(os.Stderr, "KDC integration: ", 0)))
	server := httptest.NewServer(admin)
	defer server.Close()
	resp, err := http.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous request got %v", resp.StatusCode)
	}
	opts := TransportOptions{BaseURL: server.URL, Krb5Config: filepath.Join(dir, "krb5.conf"), Principal: "ranger-agent@PDP.TEST", Keytab: filepath.Join(dir, "agent.keytab"), HTTPPrincipal: "HTTP/ranger.pdp.test"}
	tr, err := NewTransport(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	c, err := New(Config{BaseURL: server.URL, ServiceName: "gp", HTTPClient: &http.Client{Transport: tr}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	var wg sync.WaitGroup
	wg.Go(func() {
		_, err := c.Policies(ctx, -1, 0)
		if err != nil {
			t.Error(err)
		}
	})
	wg.Go(func() {
		_, err := c.Roles(ctx, -1, 0)
		if err != nil {
			t.Error(err)
		}
	})
	wg.Go(func() {
		_, err := c.Tags(ctx, -1, 0)
		if err != nil {
			t.Error(err)
		}
	})
	wg.Go(func() {
		_, err := c.UserStore(ctx, -1, 0)
		if err != nil {
			t.Error(err)
		}
	})
	wg.Wait()
	if len(seen) != 4 {
		t.Errorf("received %d authenticated download routes", len(seen))
	}
}

func TestAdminBasicAndOrigin(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "agent" || p != "example" {
			http.Error(w, "bad auth", 401)
		}
	}))
	defer s.Close()
	tr, err := NewTransport(TransportOptions{BaseURL: s.URL, Username: "agent", Password: "example"})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	res, err := (&http.Client{Transport: tr}).Get(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	other, _ := url.Parse("https://other.example.test")
	if _, err := tr.RoundTrip(&http.Request{URL: other}); err == nil {
		t.Fatal("sent credentials to a different origin")
	}
}
