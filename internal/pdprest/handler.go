// Package pdprest serves the Apache Ranger PDP v1 authorization API.
package pdprest

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/policystore"
)

// Caller resolves the authenticated principal, or the empty string.
type Caller func(*http.Request) string

// HeaderCaller accepts an authenticated identity from a trusted reverse proxy.
// The network check uses the actual TCP peer, irrespective of forwarded headers.
func HeaderCaller(header string, proxies []netip.Prefix) (Caller, error) {
	if header == "" || strings.IndexFunc(header, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c))
	}) >= 0 || len(proxies) == 0 {
		return nil, errors.New("header authentication requires a valid HTTP field name and a trusted proxy network")
	}
	networks := slices.Clone(proxies)
	return func(r *http.Request) string {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			return ""
		}
		peer, err := netip.ParseAddr(host)
		if err != nil {
			return ""
		}
		for _, network := range networks {
			if network.Contains(peer.Unmap()) {
				if values := r.Header.Values(header); len(values) == 1 {
					return strings.TrimSpace(values[0])
				}
				break
			}
		}
		return ""
	}, nil
}

type Handler struct {
	store     *policystore.Store
	service   string
	caller    Caller
	delegates map[string][]string
	mux       *http.ServeMux
}

// New binds one Greenplum service to its store. Delegation keys are service
// names or "*", and values are exact authenticated user names.
func New(store *policystore.Store, service string, caller Caller, delegates map[string][]string) (*Handler, error) {
	if store == nil || service == "" || caller == nil {
		return nil, errors.New("PDP requires a policy store, service and authenticator")
	}
	h := &Handler{store: store, service: service, caller: caller, delegates: map[string][]string{}, mux: http.NewServeMux()}
	for name, users := range delegates {
		h.delegates[name] = slices.Clone(users)
	}
	h.mux.HandleFunc("/authz/v1/authorize", h.authorize)
	h.mux.HandleFunc("/authz/v1/authorizeMulti", h.multi)
	h.mux.HandleFunc("/authz/v1/permissions", h.permissions)
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.mux.ServeHTTP(w, r) }

func request[T any](h *Handler, w http.ResponseWriter, r *http.Request) (string, *T) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		failure(w, 405, "Method not allowed")
		return "", nil
	}
	caller := h.caller(r)
	if caller == "" {
		failure(w, 401, "Authentication required")
		return "", nil
	}
	var input *T
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&input); err != nil || input == nil {
		failure(w, 400, "Expected a JSON request object")
		return "", nil
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		failure(w, 400, "Expected one JSON request object")
		return "", nil
	}
	return caller, input
}

func (h *Handler) delegated(ctx *authz.Context, caller string) bool {
	return ctx != nil && strings.TrimSpace(ctx.ServiceName) != "" &&
		(slices.Contains(h.delegates[ctx.ServiceName], caller) || slices.Contains(h.delegates["*"], caller))
}

func (h *Handler) validateCaller(w http.ResponseWriter, caller string, user *authz.User, ctx *authz.Context, accesses ...*authz.Access) bool {
	if user == nil || strings.TrimSpace(user.Name) == "" {
		failure(w, 400, "missing user info")
		return false
	}
	need := caller != user.Name || len(user.Attributes) > 0 || len(user.Groups) > 0 || len(user.Roles) > 0
	for _, a := range accesses {
		if a != nil && a.Resource != nil && len(a.Resource.Attributes) > 0 {
			need = true
			break
		}
	}
	if need && !h.delegated(ctx, caller) {
		failure(w, 403, caller+" is not authorized")
		return false
	}
	return true
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	caller, input := request[authz.Request](h, w, r)
	if input == nil || !h.validateCaller(w, caller, input.User, input.Context, input.Access) {
		return
	}
	out, err := authz.Authorize(h.store.View(), h.service, *input)
	reply(w, out, err)
}

func (h *Handler) multi(w http.ResponseWriter, r *http.Request) {
	caller, input := request[authz.MultiRequest](h, w, r)
	if input == nil {
		return
	}
	accesses := make([]*authz.Access, len(input.Accesses))
	for i := range input.Accesses {
		accesses[i] = &input.Accesses[i]
	}
	if !h.validateCaller(w, caller, input.User, input.Context, accesses...) {
		return
	}
	out, err := authz.AuthorizeMulti(h.store.View(), h.service, *input)
	reply(w, out, err)
}

func (h *Handler) permissions(w http.ResponseWriter, r *http.Request) {
	caller, input := request[authz.ResourcePermissionsRequest](h, w, r)
	if input == nil {
		return
	}
	if !h.delegated(input.Context, caller) {
		failure(w, 403, caller+" is not authorized")
		return
	}
	out, err := authz.GetResourcePermissions(h.store.View(), h.service, *input)
	reply(w, out, err)
}

func reply(w http.ResponseWriter, out any, err error) {
	if errors.Is(err, policystore.ErrNotReady) {
		failure(w, 503, "No active policy snapshot")
		return
	}
	if err != nil {
		failure(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func failure(w http.ResponseWriter, status int, message string) {
	code := strings.ReplaceAll(strings.ToUpper(http.StatusText(status)), " ", "_")
	writeJSON(w, status, struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}{code, message})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	body, err := json.Marshal(data)
	if err != nil {
		http.Error(w, fmt.Sprintf("Cannot encode PDP result: %v", err), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}
