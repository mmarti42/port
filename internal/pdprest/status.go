package pdprest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// runtimeStats mirrors the counters in RangerPdpStats. Only a dispatched
// Jersey resource method records an outcome; servlet filters and routing do not.
type runtimeStats struct {
	requests, success, badRequest, serverError, authFailure atomic.Uint64
	latencyNanos                                            atomic.Uint64
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status != 0 {
		return
	}
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

func (s *runtimeStats) observe(w http.ResponseWriter, resource func(http.ResponseWriter)) {
	start := time.Now()
	out := &statusWriter{ResponseWriter: w}
	defer func() {
		switch {
		case out.status >= 200 && out.status < 300:
			s.success.Add(1)
		case out.status == http.StatusBadRequest:
			s.badRequest.Add(1)
		case out.status == http.StatusUnauthorized || out.status == http.StatusForbidden:
			s.authFailure.Add(1)
		default:
			s.serverError.Add(1)
		}
		s.latencyNanos.Add(uint64(time.Since(start)))
		s.requests.Add(1)
	}()
	resource(out)
	if out.status == 0 {
		out.status = http.StatusOK
	}
}

func (s *runtimeStats) metrics(loaded int) []byte {
	total := s.requests.Load()
	var avg uint64
	if total > 0 {
		avg = s.latencyNanos.Load() / total / uint64(time.Millisecond)
	}
	var body strings.Builder
	for _, field := range []struct {
		name, kind string
		value      uint64
	}{
		{"requests_total", "counter", total},
		{"requests_success_total", "counter", s.success.Load()},
		{"requests_bad_request_total", "counter", s.badRequest.Load()},
		{"requests_error_total", "counter", s.serverError.Load()},
		{"auth_failures_total", "counter", s.authFailure.Load()},
		{"request_latency_avg_ms", "gauge", avg},
		{"loaded_services_count", "gauge", uint64(loaded)},
	} {
		fmt.Fprintf(&body, "# TYPE ranger_pdp_%s %s\nranger_pdp_%s %d\n", field.name, field.kind, field.name, field.value)
	}
	return []byte(body.String())
}

func (h *Handler) serveStatus(w http.ResponseWriter, r *http.Request, running bool) {
	switch r.Method {
	case http.MethodOptions:
		w.Header().Set("Allow", "GET, HEAD, OPTIONS")
		return
	case http.MethodGet, http.MethodHead:
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	loaded := 0
	if h.store.Ready() {
		loaded = 1
	}
	status := http.StatusOK
	contentType := "application/json"
	var body []byte
	switch r.URL.Path {
	case "/health/live":
		label := "UP"
		if !running {
			label, status = "DOWN", http.StatusServiceUnavailable
		}
		body, _ = json.Marshal(struct {
			Status  string `json:"status"`
			Service string `json:"service"`
			Live    bool   `json:"live"`
		}{label, "ranger-pdp", running})
	case "/health/ready":
		label := "READY"
		if !running {
			label, status = "NOT_READY", http.StatusServiceUnavailable
		}
		body, _ = json.Marshal(struct {
			Status      string `json:"status"`
			Service     string `json:"service"`
			Ready       bool   `json:"ready"`
			Initialized bool   `json:"authorizerInitialized"`
			Accepting   bool   `json:"acceptingRequests"`
			Loaded      int    `json:"loadedServicesCount"`
		}{label, "ranger-pdp", running, true, running, loaded})
	case "/metrics":
		contentType = "text/plain; version=0.0.4;charset=ISO-8859-1"
		body = h.stats.metrics(loaded)
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
