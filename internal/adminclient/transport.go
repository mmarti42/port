package adminclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

type TransportOptions struct {
	BaseURL, CAFile                              string
	Username, Password                           string
	Krb5Config, Principal, Keytab, HTTPPrincipal string
	Timeouts                                     *NetworkTimeouts
}

// NetworkTimeouts matches the independent Ranger connection and read settings.
// A zero limit disables that particular timeout.
type NetworkTimeouts struct {
	Connect, Read time.Duration
}

const DefaultConnectTimeout = 120 * time.Second
const DefaultReadTimeout = 30 * time.Second

// Transport holds connections and Kerberos sessions for one Admin origin.
type Transport struct {
	base                    *http.Transport
	origin                  *url.URL
	username, password, spn string
	krb                     *client.Client
	readTimeout             time.Duration
	dialer                  *net.Dialer
	mu                      sync.Mutex
}

func NewTransport(o TransportOptions) (*Transport, error) {
	u, err := url.Parse(o.BaseURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return nil, errors.New("invalid Ranger Admin origin")
	}
	t := &Transport{base: http.DefaultTransport.(*http.Transport).Clone(), origin: u, username: o.Username, password: o.Password, spn: o.HTTPPrincipal}
	if limits := o.Timeouts; limits != nil {
		if limits.Connect < 0 || limits.Read < 0 {
			return nil, errors.New("Ranger connect and read timeouts must be non-negative")
		}
		t.dialer = &net.Dialer{Timeout: limits.Connect, KeepAlive: 30 * time.Second}
		t.readTimeout = limits.Read
		t.base.TLSHandshakeTimeout = 0 // TLS socket reads use the same idle limit.
		t.base.DialContext = t.dialContext
	}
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
	if t.readTimeout == 0 {
		return t.base.RoundTrip(req)
	}
	return t.roundTripWithReadTimeout(req)
}

// For HTTP/1 a socket read deadline restarts even when the received bytes
// belong to a partial header, chunk frame or compressed response.
type idleConn struct {
	net.Conn
	timeout     time.Duration
	mu          sync.Mutex
	multiplexed bool
}

func (t *Transport) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := t.dialer.DialContext(ctx, network, address)
	if err != nil || t.readTimeout == 0 {
		return conn, err
	}
	return &idleConn{Conn: conn, timeout: t.readTimeout}, nil
}

func (c *idleConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	var err error
	if !c.multiplexed {
		err = c.SetReadDeadline(time.Now().Add(c.timeout))
	}
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (c *idleConn) useHTTP2() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.multiplexed {
		c.multiplexed = true
		c.SetReadDeadline(time.Time{})
	}
}

func (t *Transport) roundTripWithReadTimeout(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(req.Context())
	expire := func() { cancel(context.DeadlineExceeded) }
	var streamTimer *time.Timer
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if streamTimer != nil {
			streamTimer.Stop()
			streamTimer = nil
		}
		raw := info.Conn
		if conn, ok := raw.(*tls.Conn); ok {
			raw = conn.NetConn()
			if conn.ConnectionState().NegotiatedProtocol == "h2" {
				// Other streams may keep the socket busy while this response stalls.
				for proxyTLS, ok := raw.(*tls.Conn); ok; proxyTLS, ok = raw.(*tls.Conn) {
					raw = proxyTLS.NetConn()
				}
				if c, ok := raw.(*idleConn); ok {
					c.useHTTP2()
				}
				streamTimer = time.AfterFunc(t.readTimeout, expire)
				return
			}
		}
		// Reused HTTP/1 sockets may already have a read waiting in the pool.
		raw.SetReadDeadline(time.Now().Add(t.readTimeout))
	}}
	resp, err := t.base.RoundTrip(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if streamTimer != nil {
		streamTimer.Stop()
	}
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			err = cause
		}
		cancel(nil)
		return nil, err
	}
	body := &timedResponseBody{ReadCloser: resp.Body, cancel: cancel, ctx: ctx}
	if resp.ProtoMajor >= 2 {
		body.timeout = t.readTimeout
	}
	resp.Body = body
	return resp, nil
}

type timedResponseBody struct {
	io.ReadCloser
	ctx     context.Context
	cancel  context.CancelCauseFunc
	timeout time.Duration
}

func (b *timedResponseBody) Read(p []byte) (int, error) {
	if b.timeout == 0 {
		return b.ReadCloser.Read(p)
	}
	timer := time.AfterFunc(b.timeout, func() { b.cancel(context.DeadlineExceeded) })
	n, err := b.ReadCloser.Read(p)
	timer.Stop()
	if err != nil && context.Cause(b.ctx) != nil {
		err = context.Cause(b.ctx)
	}
	return n, err
}

func (b *timedResponseBody) Close() error {
	defer b.cancel(nil)
	return b.ReadCloser.Close()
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
