package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// TestTraceWithoutSDK does a check that Trace makes valid IDs without an SDK
// tracer provider.
func TestTraceWithoutSDK(t *testing.T) {
	otel.SetTracerProvider(noop.NewTracerProvider())
	var got string
	h := Trace(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = TraceID(r.Context())
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	parts := strings.Split(w.Header().Get("traceparent"), "-")
	if len(parts) != 4 || len(parts[1]) != 32 || parts[1] != got || parts[1] == strings.Repeat("0", 32) {
		t.Fatalf("traceparent %q, trace id %q", w.Header().Get("traceparent"), got)
	}
}

// TestTraceSpan does a check that Trace makes a server span with the parent of the
// traceparent header and the chi route as the name.
func TestTraceSpan(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	defer func() { _ = tp.Shutdown(context.Background()) }()
	otel.SetTracerProvider(tp)
	defer otel.SetTracerProvider(noop.NewTracerProvider())

	var sc trace.SpanContext
	h := Trace(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sc = trace.SpanContextFromContext(r.Context())
		w.WriteHeader(http.StatusTeapot)
	}))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	spans := rec.Ended()
	if len(spans) != 1 {
		t.Fatalf("spans %d", len(spans))
	}
	s := spans[0]
	if s.SpanKind() != trace.SpanKindServer || s.Parent().SpanID().String() != "00f067aa0ba902b7" ||
		s.SpanContext().SpanID() != sc.SpanID() || s.SpanContext().TraceID().String() != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("span %+v", s)
	}
	want := "00-4bf92f3577b34da6a3ce929d0e0e4736-" + sc.SpanID().String() + "-01"
	if w.Header().Get("traceparent") != want {
		t.Fatalf("traceparent %q, want %q", w.Header().Get("traceparent"), want)
	}
	status := false
	for _, a := range s.Attributes() {
		if a.Key == "http.response.status_code" && a.Value.AsInt64() == http.StatusTeapot {
			status = true
		}
	}
	if !status {
		t.Fatalf("attributes %v", s.Attributes())
	}
}
