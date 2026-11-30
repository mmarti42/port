package adminclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the Admin download transport, including its CA file and the hostname
// from the configured URL. Only the TCP destination is redirected to loopback.
func TestAdminTLSHostname(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames:  []string{"localhost", "*.example.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:    x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(t.TempDir(), "admin.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}

	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/service/plugins/secure/policies/download/greenplum" {
			t.Errorf("unexpected download path %q", r.URL.Path)
		}
		io.WriteString(w, policyJSON)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	defer server.Close()

	for _, tc := range []struct {
		host, trust string
		wantErr     error
	}{
		{"localhost", caFile, nil},
		{"different.test", caFile, x509.HostnameError{}},
		{"foo.example.test", caFile, nil},
		{"a.b.example.test", caFile, x509.HostnameError{}},
		{"localhost", "", x509.UnknownAuthorityError{}},
	} {
		t.Run(tc.host, func(t *testing.T) {
			baseURL := "https://" + tc.host
			tr, err := NewTransport(TransportOptions{BaseURL: baseURL, CAFile: tc.trust})
			if err != nil {
				t.Fatal(err)
			}
			defer tr.Close()
			tr.base.Proxy = nil
			tr.base.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			client := newClient(t, Config{BaseURL: baseURL, ServiceName: "greenplum", HTTPClient: &http.Client{Transport: tr}})
			before := requests.Load()
			result, err := client.Policies(t.Context(), -1, 0)
			if tc.wantErr == nil {
				if err != nil || result.Document == nil || requests.Load() != before+1 {
					t.Fatalf("expected a policy download, got %+v, error %v", result, err)
				}
				return
			}
			var hostErr x509.HostnameError
			var trustErr x509.UnknownAuthorityError
			switch tc.wantErr.(type) {
			case x509.HostnameError:
				if !errors.As(err, &hostErr) || hostErr.Host != tc.host {
					t.Fatalf("expected hostname rejection for %q, got %v", tc.host, err)
				}
			case x509.UnknownAuthorityError:
				if !errors.As(err, &trustErr) {
					t.Fatalf("expected untrusted certificate rejection, got %v", err)
				}
			}
			if result.Document != nil || requests.Load() != before {
				t.Fatal("rejected certificate allowed an HTTP download")
			}
		})
	}
}
