package refresher

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

// Opt-in, read-only exercise of a running Ranger Admin. It also verifies that
// the disk image can reconstruct the very same decision with no network calls.
func TestLiveRangerAdmin(t *testing.T) {
	base, service := os.Getenv("RANGER_TEST_ADMIN_URL"), os.Getenv("RANGER_TEST_SERVICE")
	if base == "" || service == "" {
		t.Skip("set RANGER_TEST_ADMIN_URL and RANGER_TEST_SERVICE for a running Greenplum service")
	}
	tr, err := adminclient.NewTransport(adminclient.TransportOptions{BaseURL: base, Username: os.Getenv("RANGER_TEST_USER"), Password: os.Getenv("RANGER_ADMIN_PASSWORD"), Principal: os.Getenv("RANGER_TEST_PRINCIPAL"), Keytab: os.Getenv("RANGER_TEST_KEYTAB"), CAFile: os.Getenv("RANGER_TEST_CA")})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	c, err := adminclient.New(adminclient.Config{BaseURL: base, ServiceName: service, HTTPClient: &http.Client{Transport: tr}})
	if err != nil {
		t.Fatal(err)
	}
	opts := policystore.Options{CacheFile: filepath.Join(t.TempDir(), "last-good.json")}
	s, err := policystore.NewWithOptions(service, opts)
	if err != nil {
		t.Fatal(err)
	}
	r := New(c, s)
	for i := 0; i < 2; i++ {
		if err := r.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	restored, _ := policystore.NewWithOptions(service, opts)
	if err := restored.RestoreCache(); err != nil {
		t.Fatal(err)
	}
	if !s.Ready() || s.Versions() != restored.Versions() {
		t.Fatalf("live versions %+v, restored %+v", s.Versions(), restored.Versions())
	}
	t.Logf("live service %s versions %+v", service, s.Versions())
	for _, right := range []string{"select", "insert"} {
		req := model.AccessRequest{User: "alice", AccessType: right, Resource: model.AccessResource{Elements: map[string]string{"database": "analytics", "schema": "public", "table": "orders"}}}
		result, err := s.Evaluate(req)
		if err != nil {
			t.Fatal(err)
		}
		cached, err := restored.Evaluate(req)
		if err != nil || result.IsAllowed != cached.IsAllowed || result.IsAccessDetermined != cached.IsAccessDetermined || result.PolicyID != cached.PolicyID {
			t.Fatal(result, cached, err)
		}
		t.Logf("alice %s: determined=%v allowed=%v policy=%d", right, result.IsAccessDetermined, result.IsAllowed, result.PolicyID)
	}
}
