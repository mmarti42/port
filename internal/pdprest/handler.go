// Package pdprest serves the Apache Ranger PDP v1 authorization API.
package pdprest

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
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
					if model.JavaBlank(values[0]) {
						return ""
					}
					return strings.TrimFunc(values[0], func(r rune) bool { return r <= 0x20 })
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
	stats     runtimeStats
}

// New binds one Greenplum service to its store. Delegation keys are service
// names or "*", and values are exact authenticated user names.
func New(store *policystore.Store, service string, caller Caller, delegates map[string][]string) (*Handler, error) {
	if store == nil || service == "" || caller == nil {
		return nil, errors.New("PDP requires a policy store, service and authenticator")
	}
	h := &Handler{store: store, service: service, caller: caller, delegates: map[string][]string{}}
	for name, users := range delegates {
		if model.JavaBlank(name) {
			continue
		}
		for _, user := range users {
			user = strings.TrimFunc(user, func(r rune) bool { return r <= 0x20 })
			if !model.JavaBlank(user) {
				h.delegates[name] = append(h.delegates[name], user)
			}
		}
	}
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path, status := resourcePath(r)
	if status != 0 {
		transportFailure(w, r, status)
		return
	}
	if r.Method == http.MethodOptions {
		serveOptions(w, r, path)
		return
	}
	if path == "/authz/application.wadl" {
		serveWADL(w, r)
		return
	}
	if r.Method != http.MethodPost {
		allow := resourceAllow
		if r.Method == http.MethodTrace {
			allow = "OPTIONS"
		}
		w.Header().Set("Allow", allow)
		transportFailure(w, r, http.StatusMethodNotAllowed)
		return
	}
	switch path {
	case "/authz/v1/authorize":
		h.authorize(w, r)
	case "/authz/v1/authorizeMulti":
		h.multi(w, r)
	case "/authz/v1/permissions":
		h.permissions(w, r)
	}
}

func (h *Handler) delegated(ctx *authz.Context, caller string) bool {
	if ctx == nil || model.JavaBlank(ctx.ServiceName) || model.JavaBlank(caller) {
		return false
	}
	// Ranger adds wildcard delegation users to every service at initialization.
	return slices.Contains(h.delegates[ctx.ServiceName], caller) || slices.Contains(h.delegates["*"], caller)
}

func (h *Handler) validateCaller(w http.ResponseWriter, caller string, user *authz.User, ctx *authz.Context, accesses ...*authz.Access) bool {
	if model.JavaBlank(caller) {
		failure(w, http.StatusUnauthorized, "Authentication required")
		return false
	}
	if user == nil || model.JavaBlank(user.Name) {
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
	input, media, ok := decodeEntity[authz.Request](w, r)
	if !ok {
		return
	}
	h.stats.observe(mediaWriter{nullableWireWriter(w, r), media}, func(w http.ResponseWriter) {
		var user *authz.User
		var context *authz.Context
		var access *authz.Access
		if input != nil {
			user, context, access = input.User, input.Context, input.Access
		}
		if !h.validateCaller(w, h.caller(r), user, context, access) {
			return
		}
		out, err := authz.Authorize(h.store.View(), h.service, *input)
		reply(w, echoRequestID(r, out), err)
	})
}

func (h *Handler) multi(w http.ResponseWriter, r *http.Request) {
	input, media, ok := decodeEntity[authz.MultiRequest](w, r)
	if !ok {
		return
	}
	h.stats.observe(mediaWriter{nullableWireWriter(w, r), media}, func(w http.ResponseWriter) {
		var user *authz.User
		var context *authz.Context
		var accesses []*authz.Access
		if input != nil {
			user, context = input.User, input.Context
			accesses = make([]*authz.Access, len(input.Accesses))
			for i := range input.Accesses {
				accesses[i] = &input.Accesses[i]
			}
		}
		if !h.validateCaller(w, h.caller(r), user, context, accesses...) {
			return
		}
		out, err := authz.AuthorizeMulti(h.store.View(), h.service, *input)
		reply(w, echoRequestID(r, out), err)
	})
}

func (h *Handler) permissions(w http.ResponseWriter, r *http.Request) {
	input, media, ok := decodeEntity[authz.ResourcePermissionsRequest](w, r)
	if !ok {
		return
	}
	h.stats.observe(mediaWriter{nullableWireWriter(w, r), media}, func(w http.ResponseWriter) {
		caller := h.caller(r)
		if model.JavaBlank(caller) {
			failure(w, http.StatusUnauthorized, "Authentication required")
			return
		}
		var context *authz.Context
		if input != nil {
			context = input.Context
		}
		if !h.delegated(context, caller) {
			failure(w, http.StatusForbidden, caller+" is not authorized")
			return
		}
		out, err := authz.GetResourcePermissions(h.store.View(), h.service, *input)
		reply(w, out, err)
	})
}

func reply(w http.ResponseWriter, out any, err error) {
	if errors.Is(err, policystore.ErrNotReady) {
		failure(w, 503, "No active policy snapshot")
		return
	}
	if err != nil {
		if clientError(err) {
			failure(w, http.StatusBadRequest, err.Error())
		} else {
			failure(w, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}
	writeJSON(w, 200, out)
}

func clientError(err error) bool {
	text := err.Error()
	return strings.HasPrefix(text, "AUTHZ-400-") || strings.HasPrefix(text, "E_AUTHZ--400-") || strings.HasPrefix(text, "unknown Ranger service") || strings.HasPrefix(text, "invalid name match scope")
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
		failure(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
