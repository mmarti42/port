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
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/snapshot"
)

const DefaultTimeout = 30 * time.Second

// Config identifies one Ranger service. HTTPClient supplies TLS configuration,
// authentication transports, redirects, and optional cookie-jar behavior.
// Authentication is performed by that client, with no built-in SPNEGO layer.
type Config struct {
	BaseURL     string
	ServiceName string
	HTTPClient  *http.Client
	Timeout     time.Duration
	PluginID    string
	ClusterName string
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
	baseURL            url.URL
	serviceName        string
	httpClient         *http.Client
	timeout            time.Duration
	pluginID           string
	clusterName        string
	pluginCapabilities string
	legacy             bool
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

func New(config Config) (*Client, error) {
	base, err := url.Parse(config.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse Ranger Admin base URL: %w", err)
	}
	if (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" || base.Opaque != "" {
		return nil, errors.New("Ranger Admin base URL must be an absolute HTTP(S) URL")
	}
	if base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("Ranger Admin base URL must contain only scheme, host, and optional context path")
	}
	if strings.TrimSpace(config.ServiceName) == "" {
		return nil, errors.New("Ranger service name is required")
	}
	if config.Timeout < 0 {
		return nil, errors.New("Ranger request timeout must be non-negative")
	}
	if config.Timeout == 0 {
		config.Timeout = DefaultTimeout
	}
	if config.HTTPClient == nil {
		config.HTTPClient = &http.Client{}
	}
	if config.PluginCapabilities == "" {
		config.PluginCapabilities = "0"
	}
	return &Client{
		baseURL: *base, serviceName: config.ServiceName, httpClient: config.HTTPClient,
		timeout: config.Timeout, pluginID: config.PluginID, clusterName: config.ClusterName,
		pluginCapabilities: config.PluginCapabilities, legacy: config.LegacyEndpoints,
	}, nil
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
	return download(ctx, c, roleEndpoint, lastKnownVersion, lastActivationTime, model.ParseRangerRoles)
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
func (c *Client) CloseIdleConnections() { c.httpClient.CloseIdleConnections() }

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
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	requestURL := c.downloadURL(endpoint, version, activation)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return result, fmt.Errorf("create Ranger download request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	response, err := c.httpClient.Do(request)
	if err != nil {
		return result, fmt.Errorf("download Ranger snapshot: %w", err)
	}
	defer response.Body.Close()
	result.StatusCode = response.StatusCode
	if response.StatusCode == http.StatusNotModified || (endpoint.allowNoContent && response.StatusCode == http.StatusNoContent) {
		result.NotModified = true
		return result, nil
	}
	if response.StatusCode != http.StatusOK {
		body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
		if err != nil {
			return result, fmt.Errorf("read Ranger HTTP %d error: %w", response.StatusCode, err)
		}
		return result, &HTTPError{StatusCode: response.StatusCode, Body: strings.TrimSpace(string(body))}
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

func (c *Client) downloadURL(endpoint endpoint, version, activation int64) url.URL {
	result := c.baseURL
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
