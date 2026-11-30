package adminclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdminFailoverKeepsLastRespondingServer(t *testing.T) {
	var firstStatus, secondStatus, firstCalls, secondCalls atomic.Int32
	makeAdmin := func(prefix string, status, calls *atomic.Int32) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.URL.Path != prefix+"/service/plugins/secure/policies/download/greenplum" ||
				r.URL.Query().Get("lastKnownVersion") != "17" || r.Header.Get("Accept") != "application/json" {
				t.Errorf("incorrect download %s %s", r.Method, r.URL)
			}
			name, pwd, ok := r.BasicAuth()
			if !ok || name != "plugin" || pwd != "test" {
				t.Error("missing configured Admin credentials")
			}
			w.WriteHeader(int(status.Load()))
			if status.Load() == 200 {
				io.WriteString(w, policyJSON)
			}
		}))
	}
	first := makeAdmin("/first", &firstStatus, &firstCalls)
	defer first.Close()
	second := makeAdmin("/second", &secondStatus, &secondCalls)
	defer second.Close()
	client := newClient(t, Config{BaseURL: first.URL + "/first", FailoverURLs: []string{second.URL + "/second"},
		ServiceName: "greenplum", TransportOptions: &TransportOptions{Username: "plugin", Password: "test"}})
	defer client.Close()
	client.active.Store(0) // Exercise the same initial position as the Java reference.
	firstStatus.Store(503)
	secondStatus.Store(304)
	unchanged, err := client.Policies(t.Context(), 17, 0)
	if err != nil || !unchanged.NotModified || firstCalls.Load() != 1 || secondCalls.Load() != 1 {
		t.Fatalf("failover on 503: %+v, %v", unchanged, err)
	}
	secondStatus.Store(403)
	denied, err := client.PolicyChanges(t.Context(), 17, 0)
	var status *HTTPError
	if !errors.As(err, &status) || status.StatusCode != 403 || denied.Document != nil || firstCalls.Load() != 1 {
		t.Fatalf("expected 403 at active Admin: %+v, %v", denied, err)
	}
	firstStatus.Store(200)
	secondStatus.Store(503)
	policy, err := client.Policies(t.Context(), 17, 0)
	if err != nil || policy.Document == nil || firstCalls.Load() != 2 || secondCalls.Load() != 3 {
		t.Fatalf("return to first Admin: %+v, %v", policy, err)
	}
}

func TestAdminRetryAndStop(t *testing.T) {
	for _, servers := range []int{1, 2} {
		for _, stop := range []bool{false, true} {
			t.Run(fmt.Sprintf("%dAdmins/cancel=%t", servers, stop), func(t *testing.T) {
				var calls atomic.Int32
				firstPass := make(chan struct{})
				urls := make([]string, servers)
				for i := range urls {
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if int(calls.Add(1)) == servers {
							close(firstPass)
						}
						w.WriteHeader(http.StatusServiceUnavailable)
					}))
					t.Cleanup(server.Close)
					urls[i] = server.URL
				}
				interval := time.Millisecond
				if stop {
					interval = time.Hour
				}
				client := newClient(t, Config{BaseURL: urls[0], FailoverURLs: urls[1:], ServiceName: "greenplum",
					MaxRetryAttempts: 2, RetryInterval: interval})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() {
					_, err := client.Roles(ctx, -1, 0)
					done <- err
				}()
				if stop {
					select {
					case <-firstPass:
						cancel()
					case <-time.After(3 * time.Second):
						t.Fatal("first pass did not finish")
					}
				}
				select {
				case err := <-done:
					var status *HTTPError
					if stop {
						if !errors.Is(err, context.Canceled) || int(calls.Load()) != servers {
							t.Fatalf("cancel: requests=%d, err=%v", calls.Load(), err)
						}
					} else if !errors.As(err, &status) || status.StatusCode != 503 || int(calls.Load()) != servers*3 {
						t.Fatalf("exhausted retries: requests=%d, err=%v", calls.Load(), err)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("retry did not return")
				}
			})
		}
	}
}

func TestAdminTimeoutTriesNextReplica(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer slow.Close()
	ready := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, policyJSON)
	}))
	defer ready.Close()
	client := newClient(t, Config{BaseURL: slow.URL, FailoverURLs: []string{ready.URL},
		ServiceName: "greenplum", Timeout: 200 * time.Millisecond})
	client.active.Store(0)
	result, err := client.Policies(t.Context(), -1, 0)
	if err != nil || result.Document == nil || client.active.Load() != 1 {
		t.Fatalf("expected policy from responsive replica after timeout, got %+v, %v", result, err)
	}
}

func TestAdminExhausted5xxUsesOnlyHeaders(t *testing.T) {
	var calls atomic.Int32
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer admin.Close()
	client := newClient(t, Config{BaseURL: admin.URL, ServiceName: "greenplum", MaxRetryAttempts: 1})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	result, err := client.UserStore(ctx, -1, 0)
	var failure *HTTPError
	if ctx.Err() != nil || !errors.As(err, &failure) || result.StatusCode != 503 || failure.StatusCode != 503 || calls.Load() != 2 {
		t.Fatalf("expected immediate HTTP 503 after retry, got %+v, %v", result, err)
	}
}
