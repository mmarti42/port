package pdprest

import (
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

// A user who supplies a group set still needs delegation, including a set
// containing only null. The name mapper filters that set later, inside Ranger.
func TestNullGroupDoesNotRemoveDelegationCheck(t *testing.T) {
	store, err := policystore.New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	caller, err := HeaderCaller("X-Remote-User", []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(store, "gpdb_dev", caller, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"user":{"name":"alice","groups":[null]},"access":{"resource":{"name":"database:orders"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}`
	req := httptest.NewRequest("POST", "/authz/v1/authorize", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Remote-User", "alice")
	req.RemoteAddr = "127.0.0.1:35000"
	response := httptest.NewRecorder()
	h.ServeHTTP(response, req)
	if response.Code != 403 {
		t.Fatalf("got HTTP %d, body %s", response.Code, response.Body.String())
	}
}
