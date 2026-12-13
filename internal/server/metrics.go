package server

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	httpRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "oathid_http_requests_total",
		Help: "The number of HTTP requests, by listener, route and status.",
	}, []string{"listener", "route", "status"})
	httpDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "oathid_http_request_duration_seconds",
		Help:    "The duration of HTTP requests, by listener and route.",
		Buckets: prometheus.DefBuckets,
	}, []string{"listener", "route"})
	httpErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "oathid_http_errors_total",
		Help: "The number of HTTP responses with a status of 400 or more, by listener, route and status.",
	}, []string{"listener", "route", "status"})
)

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func metricsMiddleware(listener string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			sw := &statusWriter{ResponseWriter: w}
			ctx, info := httpx.WithRequestInfo(r.Context())
			next.ServeHTTP(sw, r.WithContext(ctx))
			route := "unknown"
			if rc := chi.RouteContext(r.Context()); rc != nil && rc.RoutePattern() != "" {
				route = rc.RoutePattern()
			}
			if sw.status == 0 {
				sw.status = http.StatusOK
			}
			status := strconv.Itoa(sw.status)
			d := time.Since(start)
			httpRequests.WithLabelValues(listener, route, status).Inc()
			httpDuration.WithLabelValues(listener, route).Observe(d.Seconds())
			if sw.status >= 400 {
				httpErrors.WithLabelValues(listener, route, status).Inc()
			}
			// The request log has the route pattern, not the path and not the query:
			// a query can contain a code or a token.
			level := slog.LevelInfo
			if route == "/metrics" || strings.HasPrefix(route, "/health/") {
				level = slog.LevelDebug
			}
			attrs := []slog.Attr{slog.String("listener", listener), slog.String("method", r.Method), slog.String("route", route),
				slog.Int("status", sw.status), slog.Float64("duration_ms", float64(d.Microseconds())/1000)}
			if info.TenantID != "" {
				attrs = append(attrs, slog.String("tenant_id", info.TenantID))
			}
			slog.LogAttrs(ctx, level, "http request", attrs...)
		})
	}
}
