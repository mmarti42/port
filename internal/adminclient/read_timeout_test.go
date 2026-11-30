package adminclient

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Keep feeding valid JSON for longer than the idle timeout. A full attempt
// deadline and a silence in the middle of a 200 must each stop the transfer.
func TestAdminReadIdle(t *testing.T) {
	const idle = 250 * time.Millisecond
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP2=%t", http2), func(t *testing.T) {
			for _, mode := range []string{"stream", "silent-headers", "silent-body", "total", "cancel"} {
				t.Run(mode, func(t *testing.T) {
					readStarted := make(chan struct{})
					requestFinished := make(chan struct{})
					server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						defer close(requestFinished)
						if (r.ProtoMajor == 2) != http2 {
							t.Errorf("unexpected HTTP version %s", r.Proto)
						}
						if mode == "silent-headers" {
							<-r.Context().Done()
							return
						}
						w.WriteHeader(http.StatusOK)
						io.WriteString(w, `{"serviceName":"greenplum","serviceDef":{"name":"greenplum"},"policyVersion":17,"policies":[`)
						w.(http.Flusher).Flush()
						close(readStarted)
						if mode == "silent-body" || mode == "cancel" {
							<-r.Context().Done()
							return
						}
						description := strings.Repeat("p", 96<<10)
						for i := range 12 {
							select {
							case <-r.Context().Done():
								return
							case <-time.After(idle / 6):
								if i > 0 {
									io.WriteString(w, ",")
								}
								fmt.Fprintf(w, `{"id":%d,"name":"policy-%d","description":"%s"}`, i+1, i+1, description)
								w.(http.Flusher).Flush()
							}
						}
						io.WriteString(w, "]}")
					}))
					opts := TransportOptions{Timeouts: &NetworkTimeouts{Connect: DefaultConnectTimeout, Read: idle}}
					if http2 {
						server.EnableHTTP2 = true
						server.StartTLS()
						opts.CAFile = filepath.Join(t.TempDir(), "ca.pem")
						cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
						if err := os.WriteFile(opts.CAFile, cert, 0600); err != nil {
							t.Fatal(err)
						}
					} else {
						server.Start()
					}
					defer server.Close()
					cfg := Config{BaseURL: server.URL, ServiceName: "greenplum", TransportOptions: &opts}
					if mode == "total" {
						cfg.Timeout = idle
					}
					client := newClient(t, cfg)
					defer client.Close()
					if client.timeout != cfg.Timeout {
						t.Fatalf("unexpected attempt timeout %s", client.timeout)
					}
					ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
					defer cancel()
					if mode == "cancel" {
						go func() {
							select {
							case <-readStarted:
								cancel()
							case <-ctx.Done():
							}
						}()
					}
					got, err := client.Policies(ctx, -1, 0)
					switch mode {
					case "stream":
						if err != nil || got.Document == nil || len(got.RawJSON) <= 1<<20 || len(got.Document.Policies) != 12 {
							t.Fatalf("continuous stream: %v", err)
						}
					case "cancel":
						if !errors.Is(err, context.Canceled) {
							t.Fatalf("cancel: %v", err)
						}
					default:
						var timeout net.Error
						if got.Document != nil || !errors.As(err, &timeout) || !timeout.Timeout() || ctx.Err() != nil {
							t.Fatalf("%s: %v, parent %v", mode, err, ctx.Err())
						}
					}
					select {
					case <-requestFinished:
					case <-time.After(time.Second):
						t.Fatal("server request remained active")
					}
				})
			}
		})
	}
}

func TestAdminConnectTimeoutDuringResolution(t *testing.T) {
	const connect = 100 * time.Millisecond
	client := newClient(t, Config{BaseURL: "http://ranger.invalid", ServiceName: "greenplum",
		TransportOptions: &TransportOptions{Timeouts: &NetworkTimeouts{Connect: connect, Read: time.Second}}})
	defer client.Close()
	tr := client.servers[0].owned
	tr.base.Proxy = nil
	started := make(chan struct{}, 1)
	tr.dialer.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, err := client.Policies(ctx, -1, 0)
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() || ctx.Err() != nil {
		t.Fatalf("connect timeout: %v, parent: %v", err, ctx.Err())
	}
	select {
	case <-started:
	default:
		t.Fatal("resolver was not used")
	}
}

func TestAdminHTTP2TimeoutIsPerStream(t *testing.T) {
	const idle = 250 * time.Millisecond
	active := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		if strings.Contains(r.URL.Path, "/roles/") {
			<-r.Context().Done()
			return
		}
		close(active)
		for range 14 {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(idle / 6):
				io.WriteString(w, " ")
				w.(http.Flusher).Flush()
			}
		}
		io.WriteString(w, policyJSON)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, Config{BaseURL: server.URL, ServiceName: "greenplum", TransportOptions: &TransportOptions{CAFile: ca, Timeouts: &NetworkTimeouts{Connect: time.Second, Read: idle}}})
	defer c.Close()
	c.servers[0].owned.base.MaxConnsPerHost = 1
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	stream := make(chan error, 1)
	go func() { _, err := c.Policies(ctx, -1, 0); stream <- err }()
	select {
	case <-active:
	case <-ctx.Done():
		t.Fatal("policy stream did not start")
	}
	_, err := c.Roles(ctx, -1, 0)
	if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("silent stream: %v (parent %v)", err, ctx.Err())
	}
	if err := <-stream; err != nil {
		t.Fatalf("active stream: %v", err)
	}
}

func TestAdminReadIdleIncludesPartialHeaders(t *testing.T) {
	const idle = 250 * time.Millisecond
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		for _, line := range []string{"HTTP/1.1 200 OK", "Content-Type: application/json", "X-Progress: 1", "X-Next: 2", "Connection: close", ""} {
			fmt.Fprintf(rw, "%s\r\n", line)
			if err := rw.Flush(); err != nil {
				return
			}
			time.Sleep(idle / 4)
		}
		io.WriteString(rw, policyJSON)
		rw.Flush()
	}))
	defer server.Close()
	client := newClient(t, Config{BaseURL: server.URL, ServiceName: "greenplum", TransportOptions: &TransportOptions{Timeouts: &NetworkTimeouts{Connect: time.Second, Read: idle}}})
	defer client.Close()
	got, err := client.Policies(t.Context(), -1, 0)
	if err != nil || got.Document == nil {
		t.Fatalf("progressing HTTP headers: %v", err)
	}
}
