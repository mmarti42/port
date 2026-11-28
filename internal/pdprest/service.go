package pdprest

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"

	"github.com/mmarti42/port/internal/model"
)

// ServerHandler follows the servlet mappings installed by RangerPdpServer.
// The request ID covers status and authorization responses, including challenges.
func (h *Handler) ServerHandler(lifetime context.Context, methods ...Method) http.Handler {
	protected := Authenticate(h, methods...)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-Id")
		if model.JavaBlank(id) {
			var uuid [16]byte
			rand.Read(uuid[:])
			uuid[6] = uuid[6]&0x0f | 0x40
			uuid[8] = uuid[8]&0x3f | 0x80
			id = fmt.Sprintf("%x-%x-%x-%x-%x", uuid[:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:])
		}
		w.Header().Set("X-Request-Id", id)
		path := r.URL.Path
		switch {
		case path == "/authz" || strings.HasPrefix(path, "/authz/"):
			protected.ServeHTTP(w, r)
		case path == "/health/live" || path == "/health/ready" || path == "/metrics":
			h.serveStatus(w, r, lifetime.Err() == nil)
		default:
			http.NotFound(w, r)
		}
	})
}
