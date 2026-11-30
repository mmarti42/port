// Package adminclient downloads Ranger 2.9.0 full snapshots over HTTP(S).
// Endpoint and query names follow RangerRESTUtils and RangerAdminRESTClient at
// Apache commit 0aad6958efb0bd40b1fcac28a7cab2837e80e20e.
//
// Source references:
// https://github.com/apache/ranger/blob/release-ranger-2.9.0/agents-common/src/main/java/org/apache/ranger/plugin/util/RangerRESTUtils.java
// https://github.com/apache/ranger/blob/release-ranger-2.9.0/agents-common/src/main/java/org/apache/ranger/admin/client/RangerAdminRESTClient.java
package adminclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/snapshot"
)

const DefaultTimeout = 30 * time.Second

// Config identifies one Ranger service and its Admin replicas. Supply an
// HTTPClient for caller-managed authentication, or TransportOptions for the
// origin-bound Basic or SPNEGO transports used by the PDP.
type Config struct {
	BaseURL     string
	ServiceName string
	HTTPClient  *http.Client
	// FailoverURLs extend the circular list of replicas starting with BaseURL.
	FailoverURLs []string
	// TransportOptions creates a separately authenticated transport per origin.
	TransportOptions *TransportOptions
	MaxRetryAttempts int
	RetryInterval    time.Duration
	Timeout          time.Duration
	PluginID         string
	ClusterName      string
	// PluginCapabilities is Ranger's hexadecimal capability bitmap wire value,
	// without a 0x prefix. Leave it empty to advertise no optional capabilities.
	PluginCapabilities string
	// LegacyEndpoints selects Ranger's older download routes. Secure endpoints
	// are used by default, independently of the HTTP or HTTPS URL scheme.
	LegacyEndpoints bool
}

// Client can be shared between goroutines when its supplied http.Client and
// authentication transport support concurrent requests.
type Client struct {
	requestDeltas      bool
	servers            []adminServer
	active             *atomic.Uint32 // shared by full and delta downloads
	maxRetryAttempts   int
	retryInterval      time.Duration
	serviceName        string
	timeout            time.Duration
	pluginID           string
	clusterName        string
	pluginCapabilities string
	legacy             bool
}

type adminServer struct {
	base   url.URL
	client *http.Client
	owned  *Transport
}

// Result contains a full document on 200, or NotModified on 304. Ranger also
// treats 204 as unchanged for policy and role downloads. Errors never publish a
// partial document. Versions belong to the returned document or the caller's
// previous snapshot, rather than the HTTP response status.
type Result[T any] struct {
	Document *T
	// RawJSON is the complete validated 200 body, including fields not exposed by T.
	RawJSON     []byte
	NotModified bool
	StatusCode  int
}

// HTTPError retains the HTTP failure status and a bounded server response for
// diagnosis. It is distinguishable from network, cancellation, and JSON errors.
type HTTPError struct {
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("Ranger Admin returned HTTP %d (%s): %s", e.StatusCode, http.StatusText(e.StatusCode), e.Body)
}

var ErrTagDelta = errors.New("tag deltas require incremental update handling")
var ErrServiceNotFound = errors.New("Ranger service no longer exists")

func parseBaseURL(raw string) (*url.URL, error) {
	base, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse Ranger Admin base URL: %w", err)
	}
	if (base.Scheme != "http" && base.Scheme != "https") || base.Hostname() == "" || base.Opaque != "" {
		return nil, errors.New("Ranger Admin base URL must be an absolute HTTP(S) URL")
	}
	if base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("Ranger Admin base URL must contain only scheme, host, and optional context path")
	}
	return base, nil
}

func New(config Config) (*Client, error) {
	if strings.TrimSpace(config.ServiceName) == "" {
		return nil, errors.New("Ranger service name is required")
	}
	if config.Timeout < 0 || config.MaxRetryAttempts < 0 || config.RetryInterval < 0 {
		return nil, errors.New("Ranger timeout, retry count and interval must be non-negative")
	}
	if config.Timeout == 0 && (config.TransportOptions == nil || config.TransportOptions.Timeouts == nil) {
		config.Timeout = DefaultTimeout
	}
	if config.HTTPClient != nil && config.TransportOptions != nil {
		return nil, errors.New("supply either an HTTP client or Ranger transport options")
	}
	if config.PluginCapabilities == "" {
		config.PluginCapabilities = "0"
	}
	c := &Client{
		serviceName: config.ServiceName, active: &atomic.Uint32{},
		maxRetryAttempts: config.MaxRetryAttempts, retryInterval: config.RetryInterval,
		timeout: config.Timeout, pluginID: config.PluginID, clusterName: config.ClusterName,
		pluginCapabilities: config.PluginCapabilities, legacy: config.LegacyEndpoints,
	}
	for _, raw := range append([]string{config.BaseURL}, config.FailoverURLs...) {
		base, err := parseBaseURL(raw)
		if err != nil {
			c.Close()
			return nil, err
		}
		server := adminServer{base: *base, client: config.HTTPClient}
		if config.TransportOptions != nil {
			opts := *config.TransportOptions
			opts.BaseURL = base.String()
			server.owned, err = NewTransport(opts)
			if err != nil {
				c.Close()
				return nil, err
			}
			server.client = &http.Client{Transport: server.owned}
		} else if server.client == nil {
			server.client = &http.Client{}
		}
		c.servers = append(c.servers, server)
	}
	if len(c.servers) > 1 {
		c.active.Store(uint32(rand.IntN(len(c.servers))))
	}
	return c, nil
}

// Policies requests a full ServicePolicies document if its version changed.
// Pass lastKnownVersion=-1 and lastActivationTime=0 for an initial download.
func (c *Client) Policies(ctx context.Context, lastKnownVersion, lastActivationTime int64) (Result[snapshot.ServicePolicies], error) {
	result, err := download(ctx, c, policyEndpoint, lastKnownVersion, lastActivationTime, snapshot.Parse)
	return result, c.serviceError(err)
}

func (c *Client) serviceError(err error) error {
	var response *HTTPError
	if errors.As(err, &response) && response.StatusCode == http.StatusNotFound &&
		strings.HasPrefix(response.Body, `"RANGER_ERROR_SERVICE_NOT_FOUND: ServiceName=`+c.serviceName+`"`) {
		return errors.Join(ErrServiceNotFound, err)
	}
	return err
}

// PolicyChanges negotiates either a full bundle or a delta relative to the
// supplied version. The installer validates the document against its pinned base.
func (c *Client) PolicyChanges(ctx context.Context, version, activation int64) (Result[json.RawMessage], error) {
	negotiated := *c
	negotiated.requestDeltas = version >= 0
	result, err := download(ctx, &negotiated, policyEndpoint, version, activation, func(raw []byte) (*json.RawMessage, error) {
		if !json.Valid(raw) {
			return nil, errors.New("invalid JSON policy update")
		}
		data := json.RawMessage(raw)
		return &data, nil
	})
	return result, c.serviceError(err)
}

func (c *Client) Roles(ctx context.Context, lastKnownVersion, lastActivationTime int64) (Result[model.RangerRoles], error) {
	return download(ctx, c, roleEndpoint, lastKnownVersion, lastActivationTime, model.ParseAdminRoles)
}

func (c *Client) Tags(ctx context.Context, lastKnownVersion, lastActivationTime int64) (Result[model.ServiceTags], error) {
	result, err := download(ctx, c, tagEndpoint, lastKnownVersion, lastActivationTime, model.ParseServiceTags)
	if err != nil {
		return result, err
	}
	if result.Document != nil && result.Document.IsDelta {
		return Result[model.ServiceTags]{StatusCode: result.StatusCode}, ErrTagDelta
	}
	return result, nil
}

// TagChanges negotiates the tag delta protocol while bootstrapping with a full
// snapshot. Replacing a signature changes a tagged resource's matching rules.
func (c *Client) TagChanges(ctx context.Context, version, activation int64) (Result[model.ServiceTags], error) {
	negotiated := *c
	negotiated.requestDeltas = version >= 0
	return download(ctx, &negotiated, tagEndpoint, version, activation, model.ParseServiceTags)
}

func (c *Client) UserStore(ctx context.Context, lastKnownVersion, lastActivationTime int64) (Result[model.RangerUserStore], error) {
	return download(ctx, c, userStoreEndpoint, lastKnownVersion, lastActivationTime, model.ParseRangerUserStore)
}

// CloseIdleConnections releases idle connections owned by the HTTP client.
// With a shared HTTPClient this also affects its other users' idle connections.
func (c *Client) CloseIdleConnections() {
	for _, server := range c.servers {
		server.client.CloseIdleConnections()
	}
}

// Close releases the transports and Kerberos sessions created for this client.
func (c *Client) Close() {
	for _, server := range c.servers {
		if server.owned != nil {
			server.owned.Close()
		}
	}
}

type endpoint struct {
	securePath     string
	legacyPath     string
	versionParam   string
	deltaParam     string
	includeCluster bool
	allowNoContent bool
}

var (
	policyEndpoint = endpoint{
		"/service/plugins/secure/policies/download/", "/service/plugins/policies/download/",
		"lastKnownVersion", "supportsPolicyDeltas", true, true,
	}
	roleEndpoint = endpoint{
		"/service/roles/secure/download/", "/service/roles/download/",
		"lastKnownRoleVersion", "", true, true,
	}
	tagEndpoint = endpoint{
		"/service/tags/secure/download/", "/service/tags/download/",
		"lastKnownVersion", "supportsTagDeltas", false, false,
	}
	userStoreEndpoint = endpoint{
		"/service/xusers/secure/download/", "/service/xusers/download/",
		"lastKnownUserStoreVersion", "", true, false,
	}
)

func download[T any](ctx context.Context, c *Client, endpoint endpoint, version, activation int64, parse func([]byte) (*T, error)) (Result[T], error) {
	var result Result[T]
	if ctx == nil {
		return result, errors.New("Ranger request context is required")
	}
	response, release, err := c.openDownload(ctx, endpoint, version, activation)
	if err != nil {
		return result, fmt.Errorf("download Ranger snapshot: %w", err)
	}
	defer release()
	defer response.Body.Close()
	result.StatusCode = response.StatusCode
	if response.StatusCode == http.StatusNotModified || (endpoint.allowNoContent && response.StatusCode == http.StatusNoContent) {
		result.NotModified = true
		return result, nil
	}
	if response.StatusCode != http.StatusOK {
		// Ranger's failover path uses the 5xx headers alone. A stalled error
		// body must not delay exhaustion or conceal the status from refresh.
		if response.StatusCode/100 == 5 && (len(c.servers) > 1 || c.maxRetryAttempts > 0) {
			return result, &HTTPError{StatusCode: response.StatusCode}
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
		status := &HTTPError{StatusCode: response.StatusCode, Body: strings.TrimSpace(string(body))}
		if err != nil {
			return result, errors.Join(status, fmt.Errorf("read Ranger error body: %w", err))
		}
		return result, status
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return result, fmt.Errorf("read Ranger snapshot: %w", err)
	}
	document, err := parse(body)
	if err != nil {
		return result, fmt.Errorf("decode Ranger snapshot: %w", err)
	}
	result.Document = document
	result.RawJSON = body
	return result, nil
}

// Match RangerRESTClient.get: a 4xx or 304 identifies a responding Admin.
// Decode the body only after selection, so a malformed 200 cannot be replaced
// with a different policy generation from another Admin.
func (c *Client) openDownload(ctx context.Context, endpoint endpoint, version, activation int64) (*http.Response, context.CancelFunc, error) {
	start := int(c.active.Load())
	for cycle := 0; ; cycle++ {
		for offset := range c.servers {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			index := (start + offset) % len(c.servers)
			server := c.servers[index]
			u := c.downloadURL(server.base, endpoint, version, activation)
			attempt, cancel := c.attemptContext(ctx)
			req, err := http.NewRequestWithContext(attempt, http.MethodGet, u.String(), nil)
			if err != nil {
				cancel()
				return nil, nil, err
			}
			req.Header.Set("Accept", "application/json")
			response, err := server.client.Do(req)
			if err == nil && response.StatusCode/100 != 5 {
				c.active.Store(uint32(index))
				return response, cancel, nil
			}
			if offset+1 == len(c.servers) && cycle == c.maxRetryAttempts {
				if err == nil {
					return response, cancel, nil
				}
				cancel()
				return nil, nil, err
			}
			if err == nil {
				response.Body.Close()
			}
			cancel()
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(c.retryInterval):
		}
	}
}

func (c *Client) attemptContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if c.timeout > 0 {
		return context.WithTimeout(ctx, c.timeout)
	}
	return context.WithCancel(ctx)
}

func (c *Client) downloadURL(result url.URL, endpoint endpoint, version, activation int64) url.URL {
	path := endpoint.securePath
	if c.legacy {
		path = endpoint.legacyPath
	}
	// Build RawPath as well as Path so '/', '%', '#', and '?' in a service
	// name remain inside its final path segment.
	result.RawPath = strings.TrimRight(result.EscapedPath(), "/") + path + url.PathEscape(c.serviceName)
	result.Path, _ = url.PathUnescape(result.RawPath)
	query := make(url.Values)
	query.Set(endpoint.versionParam, strconv.FormatInt(version, 10))
	query.Set("lastActivationTime", strconv.FormatInt(activation, 10))
	query.Set("pluginId", c.pluginID)
	query.Set("pluginCapabilities", c.pluginCapabilities)
	if endpoint.includeCluster {
		query.Set("clusterName", c.clusterName)
	}
	if endpoint.deltaParam != "" {
		query.Set(endpoint.deltaParam, strconv.FormatBool(c.requestDeltas))
	}
	result.RawQuery = query.Encode()
	return result
}
