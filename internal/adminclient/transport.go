package adminclient

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

type TransportOptions struct {
	BaseURL, CAFile                              string
	Username, Password                           string
	Krb5Config, Principal, Keytab, HTTPPrincipal string
}

// Transport holds connections and Kerberos sessions for one Admin origin.
type Transport struct {
	base                    *http.Transport
	origin                  *url.URL
	username, password, spn string
	krb                     *client.Client
	mu                      sync.Mutex
}

func NewTransport(o TransportOptions) (*Transport, error) {
	u, err := url.Parse(o.BaseURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return nil, errors.New("invalid Ranger Admin origin")
	}
	t := &Transport{base: http.DefaultTransport.(*http.Transport).Clone(), origin: u, username: o.Username, password: o.Password, spn: o.HTTPPrincipal}
	if o.CAFile != "" {
		certs, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, err
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(certs) {
			return nil, errors.New("no CA certificate in PEM file")
		}
		t.base.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	if o.Keytab != "" || o.Principal != "" || o.HTTPPrincipal != "" {
		at := strings.LastIndexByte(o.Principal, '@')
		if o.Username != "" || o.Password != "" || o.Keytab == "" || at <= 0 || at == len(o.Principal)-1 {
			return nil, errors.New("Kerberos requires a keytab and principal@REALM and cannot share Basic credentials")
		}
		if o.Krb5Config == "" {
			o.Krb5Config = "/etc/krb5.conf"
		}
		conf, err := config.Load(o.Krb5Config)
		if err != nil {
			return nil, err
		}
		kt, err := keytab.Load(o.Keytab)
		if err != nil {
			return nil, err
		}
		t.krb = client.NewWithKeytab(o.Principal[:at], o.Principal[at+1:], kt, conf)
		if t.spn == "" {
			t.spn = "HTTP/" + strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		}
	} else if o.Password != "" && o.Username == "" {
		return nil, errors.New("Basic authentication requires a user")
	}
	return t, nil
}

func (t *Transport) RoundTrip(request *http.Request) (*http.Response, error) {
	if !strings.EqualFold(request.URL.Host, t.origin.Host) || request.URL.Scheme != t.origin.Scheme {
		return nil, fmt.Errorf("Ranger Admin request left configured origin")
	}
	req := request.Clone(request.Context())
	if t.krb != nil {
		t.mu.Lock()
		err := spnego.SetSPNEGOHeader(t.krb, req, t.spn)
		t.mu.Unlock()
		if err != nil {
			return nil, fmt.Errorf("Ranger Admin SPNEGO: %w", err)
		}
	} else if t.username != "" {
		req.SetBasicAuth(t.username, t.password)
	}
	return t.base.RoundTrip(req)
}

func (t *Transport) CloseIdleConnections() { t.base.CloseIdleConnections() }

func (t *Transport) Close() {
	t.CloseIdleConnections()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.krb != nil {
		t.krb.Destroy()
	}
}
