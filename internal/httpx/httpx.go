package httpx

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

type ctxKey int

const traceKey ctxKey = 1

// TraceID returns the trace ID of the request context: the trace ID of the
// OpenTelemetry span context, else the trace ID that WithTraceID set.
func TraceID(ctx context.Context) string {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		return sc.TraceID().String()
	}
	v, _ := ctx.Value(traceKey).(string)
	return v
}

// WithTraceID returns a context with the trace ID. TraceID uses it only if the
// context has no valid span context.
func WithTraceID(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, traceKey, traceID)
}

// tracePropagator reads the W3C traceparent header of a request. Trace does not
// read the baggage header: a client of the public listener must not put values
// into the context that OathID sends to hooks and webhooks.
var tracePropagator = propagation.TraceContext{}

// Trace starts a server span for each request. It accepts the W3C traceparent
// header of the request as the parent. The span name is the method and the chi
// route pattern. The response has the traceparent header of the span, thus the
// response header, the trace_id of a problem and the trace_id of the logs agree.
// Without an SDK tracer provider, Trace keeps the trace ID of the request (or makes
// a new trace ID) and makes a new span ID.
func Trace(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parent := tracePropagator.Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		remote := trace.SpanContextFromContext(parent)
		ctx, span := otel.Tracer(tracerName).Start(parent, r.Method,
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(attribute.String("http.request.method", r.Method)))
		defer span.End()
		sc := span.SpanContext()
		if !sc.IsValid() || (remote.IsValid() && sc.SpanID() == remote.SpanID()) {
			// No SDK: the span is not recording and has no own IDs.
			sc = localSpanContext(remote)
			ctx = trace.ContextWithSpanContext(ctx, sc)
		}
		w.Header().Set("traceparent", "00-"+sc.TraceID().String()+"-"+sc.SpanID().String()+"-"+sc.TraceFlags().String())
		sw := &traceStatusWriter{ResponseWriter: w}
		r = r.WithContext(ctx)
		next.ServeHTTP(sw, r)
		if rc := chi.RouteContext(r.Context()); rc != nil && rc.RoutePattern() != "" {
			span.SetName(r.Method + " " + rc.RoutePattern())
			span.SetAttributes(attribute.String("http.route", rc.RoutePattern()))
		}
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		span.SetAttributes(attribute.Int("http.response.status_code", status))
		if status >= 500 {
			span.SetStatus(codes.Error, http.StatusText(status))
		}
	})
}

const tracerName = "github.com/oathid/oathid/internal/httpx"

// localSpanContext returns a span context with a new span ID. It keeps the trace
// ID and the flags of the remote span context if it is valid.
func localSpanContext(remote trace.SpanContext) trace.SpanContext {
	cfg := trace.SpanContextConfig{TraceFlags: trace.FlagsSampled}
	if remote.IsValid() {
		cfg.TraceID = remote.TraceID()
		cfg.TraceFlags = remote.TraceFlags()
	} else {
		_, _ = rand.Read(cfg.TraceID[:])
	}
	for !cfg.SpanID.IsValid() {
		_, _ = rand.Read(cfg.SpanID[:])
	}
	for !cfg.TraceID.IsValid() {
		_, _ = rand.Read(cfg.TraceID[:])
	}
	return trace.NewSpanContext(cfg)
}

// traceStatusWriter keeps the status of the response for the span.
type traceStatusWriter struct {
	http.ResponseWriter
	status int
}

func (w *traceStatusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *traceStatusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *traceStatusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Recover changes a panic into an internal_error problem.
func Recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				slog.ErrorContext(r.Context(), "panic", "value", v, "path", r.URL.Path)
				WriteProblem(w, r, errors.New("panic"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// WriteJSON writes v as JSON with the status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// MaxBody is the maximum size of a JSON request body.
const MaxBody = 1 << 20

// DecodeJSON reads a JSON body into v. It accepts application/json and
// application/merge-patch+json.
func DecodeJSON(r *http.Request, v any) error {
	ct := r.Header.Get("Content-Type")
	if ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil || (mt != "application/json" && mt != "application/merge-patch+json") {
			return E(ErrUnsupportedMediaType, "use application/json")
		}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		return E(ErrInvalidRequest, "cannot read the body")
	}
	if len(body) > MaxBody {
		return E(ErrInvalidRequest, "the body is too large")
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return E(ErrInvalidRequest, "the body is empty")
	}
	if err := json.Unmarshal(body, v); err != nil {
		return E(ErrInvalidRequest, "the body is not valid JSON: %v", err)
	}
	return nil
}

// ClientIP returns the address of the client. If the peer is a proxy on a loopback
// or private address, it reads X-Forwarded-For from the right and returns the first
// address that is not loopback or private: the proxy appends the real address, and a
// client can only add addresses on the left. If all addresses are loopback or
// private, it returns the leftmost address. Else it returns the peer address.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	if peer == nil {
		return host
	}
	if !internal(peer) {
		return peer.String()
	}
	var hops []net.IP
	for _, v := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(v, ",") {
			if ip := net.ParseIP(strings.TrimSpace(part)); ip != nil {
				hops = append(hops, ip)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		if !internal(hops[i]) {
			return hops[i].String()
		}
	}
	if len(hops) > 0 {
		return hops[0].String()
	}
	return peer.String()
}

func internal(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

// NotFound writes the not_found problem.
func NotFound(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, E(ErrNotFound, ""))
}

// MethodNotAllowed writes the method_not_allowed problem.
func MethodNotAllowed(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, E(ErrMethodNotAllowed, ""))
}

// RequestInfo holds the values that a middleware finds after the request log
// middleware started, for example the tenant. The request log line reads them.
type RequestInfo struct {
	TenantID string
}

type requestInfoKey struct{}

// WithRequestInfo returns a context with an empty RequestInfo.
func WithRequestInfo(ctx context.Context) (context.Context, *RequestInfo) {
	ri := &RequestInfo{}
	return context.WithValue(ctx, requestInfoKey{}, ri), ri
}

// RequestInfoFrom returns the RequestInfo of the context, or nil.
func RequestInfoFrom(ctx context.Context) *RequestInfo {
	ri, _ := ctx.Value(requestInfoKey{}).(*RequestInfo)
	return ri
}
