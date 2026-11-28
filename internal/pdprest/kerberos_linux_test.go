//go:build linux && cgo && mitgss

package pdprest

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/kerberos"
	"github.com/mmarti42/port/internal/policystore"
)

func TestMITKDCInboundPDP(t *testing.T) {
	dir := os.Getenv("RANGER_TEST_KDC")
	if dir == "" {
		t.Skip("run the Compose kerberos-test profile")
	}
	acceptor, err := kerberos.NewAcceptor("HTTP/ranger.pdp.test@PDP.TEST", filepath.Join(dir, "http.keytab"))
	if err != nil {
		t.Fatal(err)
	}
	defer acceptor.Close()
	store, _ := policystore.New("gpdb_dev")
	if err := store.LoadFiles("../../testdata/greenplum/greenplum_access.json", "", "", ""); err != nil {
		t.Fatal(err)
	}
	h, err := New(store, "gpdb_dev", AuthenticatedCaller, map[string][]string{"gpdb_dev": {"ranger-agent"}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h.ServerHandler(t.Context(), KerberosMethod(acceptor.Accept)))
	defer server.Close()
	address := server.URL + "/authz/v1/authorize"
	req := `{"user":{"name":"alice"},"access":{"resource":{"name":"table:analytics/public/orders"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}`
	anonymous, _ := http.NewRequest("POST", address, strings.NewReader(req))
	anonymous.Header.Set("X-Remote-User", "ranger-agent")
	r, err := server.Client().Do(anonymous)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 401 || r.Header.Get("WWW-Authenticate") != "Negotiate" {
		t.Fatal(r.Status, r.Header)
	}
	tr, err := adminclient.NewTransport(adminclient.TransportOptions{BaseURL: server.URL, Principal: "ranger-agent@PDP.TEST", Keytab: filepath.Join(dir, "agent.keytab"), Krb5Config: filepath.Join(dir, "krb5.conf"), HTTPPrincipal: "HTTP/ranger.pdp.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	r, err = (&http.Client{Transport: tr}).Post(address, "application/json", strings.NewReader(req))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil || r.StatusCode != 200 || !strings.Contains(string(out), `"decision":"ALLOW"`) || !strings.Contains(string(out), `"id":101`) {
		t.Fatal(r.Status, string(out), err)
	}
}
