//go:build linux && cgo && mitgss

package pdprest

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/kerberos"
)

func TestMITKDCNameRulesCLI(t *testing.T) {
	dir := os.Getenv("RANGER_TEST_KDC")
	if dir == "" {
		t.Skip("run the Compose kerberos-test profile")
	}
	if realm := kerberos.DefaultRealm(); realm != "PDP.TEST" {
		t.Fatalf("system MIT default realm: %q", realm)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	bin := filepath.Join(t.TempDir(), "ranger-pdp")
	build := exec.CommandContext(ctx, "go", "build", "-tags", "mitgss", "-o", bin, "../../cmd/ranger-pdp")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build command: %v\n%s", err, out)
	}
	socket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := socket.Addr().String()
	socket.Close()
	// The client owns only ranger-agent's ticket. A request for alice can
	// succeed without delegates only if the actual HTTP principal was mapped.
	rules := "RULE:[1:$1@$0](ranger-agent@PDP[.]TEST)s/^[^@]+@.*$/ALICE//L DEFAULT"
	cmd := exec.CommandContext(ctx, bin, "-service", "gpdb_dev", "-policies", "../../testdata/greenplum/greenplum_access.json",
		"-listen", addr, "-http-principal", "HTTP/ranger.pdp.test@PDP.TEST", "-http-keytab", filepath.Join(dir, "http.keytab"), "-http-name-rules", rules)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	root := "http://" + addr
	address := root + "/authz/v1/authorize"
	ready := time.Now().Add(5 * time.Second)
	for {
		response, err := http.Get(address)
		if err == nil {
			response.Body.Close()
			if response.StatusCode != 401 {
				t.Fatalf("anonymous status: %s", response.Status)
			}
			break
		}
		if time.Now().After(ready) {
			t.Fatalf("PDP startup: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	tr, err := adminclient.NewTransport(adminclient.TransportOptions{BaseURL: root, Principal: "ranger-agent@PDP.TEST", Keytab: filepath.Join(dir, "agent.keytab"),
		Krb5Config: filepath.Join(dir, "krb5.conf"), HTTPPrincipal: "HTTP/ranger.pdp.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	client := http.Client{Transport: tr, Timeout: 5 * time.Second}
	for _, tc := range []struct {
		user   string
		status int
	}{{"alice", 200}, {"ranger-agent", 403}} {
		body := `{"user":{"name":"` + tc.user + `"},"access":{"resource":{"name":"table:analytics/public/orders"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}`
		r, err := client.Post(address, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		out, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || r.StatusCode != tc.status || tc.status == 200 && !strings.Contains(string(out), `"decision":"ALLOW"`) {
			t.Fatalf("%s: %s, %s, %v", tc.user, r.Status, out, err)
		}
	}
}
