package adminclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/snapshot"
)

const policyJSON = `{"serviceName":"greenplum","serviceDef":{"name":"greenplum"},"policyVersion":17,"policies":[]}`

type responseResult struct {
	status      int
	notModified bool
	document    bool
}

type operation struct {
	name           string
	securePath     string
	legacyPath     string
	versionParam   string
	deltaParam     string
	includeCluster bool
	allowNoContent bool
	json           string
	call           func(context.Context, *Client) (responseResult, error)
}

var operations = []operation{
	{
		name: "policies", securePath: "/service/plugins/secure/policies/download/", legacyPath: "/service/plugins/policies/download/",
		versionParam: "lastKnownVersion", deltaParam: "supportsPolicyDeltas", includeCluster: true, allowNoContent: true,
		json: policyJSON,
		call: func(ctx context.Context, client *Client) (responseResult, error) {
			result, err := client.Policies(ctx, 12, 1234567890)
			return responseResult{result.StatusCode, result.NotModified, result.Document != nil}, err
		},
	},
	{
		name: "roles", securePath: "/service/roles/secure/download/", legacyPath: "/service/roles/download/",
		versionParam: "lastKnownRoleVersion", includeCluster: true, allowNoContent: true,
		json: `{"serviceName":"greenplum","roleVersion":17,"rangerRoles":[{"name":"analyst","users":[{"name":"alice"}]}]}`,
		call: func(ctx context.Context, client *Client) (responseResult, error) {
			result, err := client.Roles(ctx, 12, 1234567890)
			return responseResult{result.StatusCode, result.NotModified, result.Document != nil}, err
		},
	},
	{
		name: "tags", securePath: "/service/tags/secure/download/", legacyPath: "/service/tags/download/",
		versionParam: "lastKnownVersion", deltaParam: "supportsTagDeltas",
		json: `{"serviceName":"greenplum","tagVersion":17,"isDelta":false,"tags":{"1":{"type":"PII"}}}`,
		call: func(ctx context.Context, client *Client) (responseResult, error) {
			result, err := client.Tags(ctx, 12, 1234567890)
			return responseResult{result.StatusCode, result.NotModified, result.Document != nil}, err
		},
	},
	{
		name: "userstore", securePath: "/service/xusers/secure/download/", legacyPath: "/service/xusers/download/",
		versionParam: "lastKnownUserStoreVersion", includeCluster: true,
		json: `{"userStoreVersion":17,"userGroupMapping":{"alice":["analysts"]}}`,
		call: func(ctx context.Context, client *Client) (responseResult, error) {
			result, err := client.UserStore(ctx, 12, 1234567890)
			return responseResult{result.StatusCode, result.NotModified, result.Document != nil}, err
		},
	},
}

func TestDownloadRoutesAndParameters(t *testing.T) {
	const service = "gp db/qa?%#тест"
	for _, legacy := range []bool{false, true} {
		for _, op := range operations {
			t.Run(fmt.Sprintf("%s/legacy=%t", op.name, legacy), func(t *testing.T) {
				var received atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					received.Add(1)
					path := op.securePath
					if legacy {
						path = op.legacyPath
					}
					if got, want := r.URL.EscapedPath(), "/ranger%20admin"+path+url.PathEscape(service); got != want {
						t.Errorf("request escaped path = %q, want %q", got, want)
					}
					if r.Method != http.MethodGet || r.Header.Get("Accept") != "application/json" {
						t.Errorf("request method/Accept = %s/%q", r.Method, r.Header.Get("Accept"))
					}
					wantQuery := url.Values{
						op.versionParam:      {"12"},
						"lastActivationTime": {"1234567890"},
						"pluginId":           {"worker+1@host"},
						"pluginCapabilities": {"7fffffffffffffff"},
					}
					if op.includeCluster {
						wantQuery.Set("clusterName", "cluster/one & two")
					}
					if op.deltaParam != "" {
						wantQuery.Set(op.deltaParam, "false")
					}
					if !reflect.DeepEqual(r.URL.Query(), wantQuery) {
						t.Errorf("query = %v, want %v", r.URL.Query(), wantQuery)
					}
					if r.Header.Get("Authorization") != "Bearer test-token" {
						t.Error("caller transport authorization was not used")
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, op.json)
				}))
				defer server.Close()
				httpClient := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
					request = request.Clone(request.Context())
					request.Header.Set("Authorization", "Bearer test-token")
					return http.DefaultTransport.RoundTrip(request)
				})}
				client := newClient(t, Config{
					BaseURL: server.URL + "/ranger%20admin/", ServiceName: service,
					HTTPClient: httpClient, LegacyEndpoints: legacy,
					PluginID: "worker+1@host", ClusterName: "cluster/one & two", PluginCapabilities: "7fffffffffffffff",
				})
				result, err := op.call(context.Background(), client)
				if err != nil {
					t.Fatal(err)
				}
				if result != (responseResult{status: 200, document: true}) || received.Load() != 1 {
					t.Fatalf("result = %+v, requests = %d", result, received.Load())
				}
			})
		}
	}
}

func TestTypedDocuments(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, op := range operations {
			if strings.HasPrefix(r.URL.Path, op.securePath) {
				_, _ = io.WriteString(w, op.json)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	client := newClient(t, Config{BaseURL: server.URL, ServiceName: "greenplum"})
	ctx := context.Background()
	policies, err := client.Policies(ctx, -1, 0)
	if err != nil || policies.Document == nil || *policies.Document.PolicyVersion != 17 || policies.Document.ServiceDef.Name != "greenplum" {
		t.Fatalf("policies = %+v, error = %v", policies, err)
	}
	roles, err := client.Roles(ctx, -1, 0)
	if err != nil || roles.Document == nil || *roles.Document.RoleVersion != 17 || roles.Document.RangerRoles[0].Users[0].Name != "alice" {
		t.Fatalf("roles = %+v, error = %v", roles, err)
	}
	tags, err := client.Tags(ctx, -1, 0)
	if err != nil || tags.Document == nil || *tags.Document.TagVersion != 17 || tags.Document.Tags[1].Type != "PII" {
		t.Fatalf("tags = %+v, error = %v", tags, err)
	}
	users, err := client.UserStore(ctx, -1, 0)
	if err != nil || users.Document == nil || *users.Document.UserStoreVersion != 17 || users.Document.UserGroupMapping["alice"][0] != "analysts" {
		t.Fatalf("userstore = %+v, error = %v", users, err)
	}
}

func TestHTTPStatus(t *testing.T) {
	for _, op := range operations {
		for _, status := range []int{204, 304, 400, 401, 403, 404, 429, 500} {
			t.Run(fmt.Sprintf("%s/%d", op.name, status), func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(status)
					_, _ = io.WriteString(w, "download forbidden")
				}))
				defer server.Close()
				client := newClient(t, Config{BaseURL: server.URL, ServiceName: "greenplum"})
				result, err := op.call(context.Background(), client)
				unchanged := status == 304 || (status == 204 && op.allowNoContent)
				if result.status != status || result.document || result.notModified != unchanged {
					t.Fatalf("result = %+v", result)
				}
				if unchanged {
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				var httpError *HTTPError
				if !errors.As(err, &httpError) || httpError.StatusCode != status {
					t.Fatalf("error = %v, want HTTPError(%d)", err, status)
				}
				if status != 204 && httpError.Body != "download forbidden" {
					t.Errorf("error body = %q", httpError.Body)
				}
			})
		}
	}
}

func TestMalformedDocumentsDoNotPublish(t *testing.T) {
	for _, op := range operations {
		for _, body := range []string{"", "null", "[]", `{"unterminated":`, op.json + "{}"} {
			t.Run(op.name+"/"+body, func(t *testing.T) {
				client := newClient(t, Config{
					BaseURL: "https://ranger.invalid", ServiceName: "greenplum",
					HTTPClient: &http.Client{Transport: responseTransport(200, io.NopCloser(strings.NewReader(body)))},
				})
				result, err := op.call(context.Background(), client)
				if err == nil || result != (responseResult{status: 200}) {
					t.Fatalf("result = %+v, error = %v", result, err)
				}
			})
		}
	}
}

func TestRejectDeltas(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		op   operation
		want error
	}{
		{"policies", `{"serviceName":"greenplum","serviceDef":{"name":"greenplum"},"policyDeltas":[]}`, operations[0], snapshot.ErrPolicyDeltas},
		{"tag-policies", `{"serviceName":"greenplum","serviceDef":{"name":"greenplum"},"tagPolicies":{"serviceName":"tags","serviceDef":{"name":"tag"},"policyDeltas":[]}}`, operations[0], snapshot.ErrPolicyDeltas},
		{"zone-policies", `{"serviceName":"greenplum","serviceDef":{"name":"greenplum"},"securityZones":{"zone":{"policyDeltas":[]}}}`, operations[0], snapshot.ErrPolicyDeltas},
		{"tags", `{"serviceName":"greenplum","tagVersion":17,"isDelta":true}`, operations[2], ErrTagDelta},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := newClient(t, Config{
				BaseURL: "https://ranger.invalid", ServiceName: "greenplum",
				HTTPClient: &http.Client{Transport: responseTransport(200, io.NopCloser(strings.NewReader(test.body)))},
			})
			result, err := test.op.call(context.Background(), client)
			if !errors.Is(err, test.want) || result != (responseResult{status: 200}) {
				t.Fatalf("result = %+v, error = %v, want %v", result, err, test.want)
			}
		})
	}
}

func TestTLSAndCallerCookieJar(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) > 1 {
			cookie, err := r.Cookie("session")
			if err != nil || cookie.Value != "authenticated" {
				t.Error("caller HTTP client's cookie jar did not preserve the session")
			}
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "authenticated", Secure: true, Path: "/"})
		_, _ = io.WriteString(w, policyJSON)
	}))
	defer server.Close()
	httpClient := server.Client()
	httpClient.Timeout = time.Second
	httpClient.Jar, _ = cookiejar.New(nil)
	transport := httpClient.Transport
	client := newClient(t, Config{BaseURL: server.URL, ServiceName: "greenplum", HTTPClient: httpClient, Timeout: 2 * time.Second})
	for range 2 {
		if _, err := client.Policies(context.Background(), -1, 0); err != nil {
			t.Fatal(err)
		}
	}
	if httpClient.Timeout != time.Second || httpClient.Transport != transport || httpClient.Jar == nil {
		t.Fatal("client changed the caller's HTTP client configuration")
	}
	// The default client must keep ordinary certificate verification enabled.
	client = newClient(t, Config{BaseURL: server.URL, ServiceName: "greenplum"})
	if _, err := client.Policies(context.Background(), -1, 0); err == nil {
		t.Fatal("default transport accepted an untrusted TLS certificate")
	}
}

func TestTimeoutAndCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()
	t.Run("configured-timeout", func(t *testing.T) {
		client := newClient(t, Config{BaseURL: server.URL, ServiceName: "greenplum", Timeout: 25 * time.Millisecond})
		result, err := client.Policies(context.Background(), -1, 0)
		if !errors.Is(err, context.DeadlineExceeded) || result.Document != nil {
			t.Fatalf("result = %+v, error = %v", result, err)
		}
	})
	t.Run("earlier-context-deadline", func(t *testing.T) {
		client := newClient(t, Config{BaseURL: server.URL, ServiceName: "greenplum", Timeout: time.Second})
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancel()
		_, err := client.Policies(ctx, -1, 0)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("canceled", func(t *testing.T) {
		client := newClient(t, Config{BaseURL: server.URL, ServiceName: "greenplum"})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := client.Policies(ctx, -1, 0)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("nil-context", func(t *testing.T) {
		client := newClient(t, Config{BaseURL: server.URL, ServiceName: "greenplum"})
		if _, err := client.Policies(nil, -1, 0); err == nil {
			t.Fatal("nil context accepted")
		}
	})
}

func TestResponseBodiesClose(t *testing.T) {
	readError := errors.New("body read failed")
	for _, test := range []struct {
		name   string
		status int
		reader io.Reader
		want   error
	}{
		{"success", 200, strings.NewReader(policyJSON), nil},
		{"unchanged", 304, strings.NewReader(""), nil},
		{"invalid", 200, strings.NewReader("invalid"), nil},
		{"http-error", 403, strings.NewReader("forbidden"), nil},
		{"read-error", 200, errorReader{readError}, readError},
		{"error-body-read-error", 500, errorReader{readError}, readError},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := &trackedBody{Reader: test.reader}
			client := newClient(t, Config{
				BaseURL: "https://ranger.invalid", ServiceName: "greenplum",
				HTTPClient: &http.Client{Transport: responseTransport(test.status, body)},
			})
			_, err := client.Policies(context.Background(), -1, 0)
			if !body.closed {
				t.Fatal("response body was not closed")
			}
			if test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestHTTPErrorBodyIsBounded(t *testing.T) {
	body := &trackedBody{Reader: strings.NewReader(strings.Repeat("x", 10000))}
	client := newClient(t, Config{
		BaseURL: "https://ranger.invalid", ServiceName: "greenplum",
		HTTPClient: &http.Client{Transport: responseTransport(500, body)},
	})
	_, err := client.Policies(context.Background(), -1, 0)
	var httpError *HTTPError
	if !errors.As(err, &httpError) || len(httpError.Body) != 4096 || !body.closed {
		t.Fatalf("error = %v, body closed = %t", err, body.closed)
	}
}

func TestTransportError(t *testing.T) {
	want := errors.New("authentication transport failed")
	client := newClient(t, Config{
		BaseURL: "https://ranger.invalid", ServiceName: "greenplum",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, want })},
	})
	result, err := client.Policies(context.Background(), -1, 0)
	if !errors.Is(err, want) || result.Document != nil || result.StatusCode != 0 {
		t.Fatalf("result = %+v, error = %v", result, err)
	}
}

func TestNewValidationAndDefaults(t *testing.T) {
	for _, baseURL := range []string{"", "/relative", "ftp://ranger", "http:/ranger", "https://user:password@ranger", "https://ranger?x=y", "https://ranger#fragment", "https://%zz"} {
		if client, err := New(Config{BaseURL: baseURL, ServiceName: "greenplum"}); err == nil {
			t.Errorf("New(%q) = %+v, want error", baseURL, client)
		}
	}
	if _, err := New(Config{BaseURL: "https://ranger", ServiceName: " \t"}); err == nil {
		t.Error("empty service name accepted")
	}
	if _, err := New(Config{BaseURL: "https://ranger", ServiceName: "greenplum", Timeout: -time.Second}); err == nil {
		t.Error("negative timeout accepted")
	}
	client := newClient(t, Config{BaseURL: "https://ranger", ServiceName: "greenplum"})
	if client.timeout != DefaultTimeout || client.servers[0].client == nil {
		t.Fatalf("defaults = %+v", client)
	}
	requestURL := client.downloadURL(client.servers[0].base, policyEndpoint, -1, 0)
	if requestURL.Query().Get("lastKnownVersion") != "-1" || requestURL.Query().Get("lastActivationTime") != "0" || requestURL.Query().Get("pluginCapabilities") != "0" {
		t.Fatalf("initial download query = %v", requestURL.Query())
	}
}

func newClient(t *testing.T, config Config) *Client {
	t.Helper()
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func responseTransport(status int, body io.ReadCloser) http.RoundTripper {
	return roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: body, Header: make(http.Header), Request: request}, nil
	})
}

type trackedBody struct {
	io.Reader
	closed bool
}

func (b *trackedBody) Close() error { b.closed = true; return nil }

type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) { return 0, r.err }
