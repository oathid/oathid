package telemetry_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/telemetry"
	"github.com/oathid/oathid/internal/tenant"
)

const (
	jwt   = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJpZG5fMDEifQ.c2lnbmF0dXJl"
	email = "ada.lovelace@example.com"
	key   = "oak_9f8e7d6c5b4a39281706f5e4d3c2b1a0"
	code  = "482913"
)

func TestRedaction(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(telemetry.NewLogHandler(&buf, slog.LevelDebug)).With("preset", "whsec_abc123")
	log.Info("sign-in of "+email+" with code "+code,
		"email", email,
		"token", jwt,
		"api_key", key,
		"code", code,
		"secret", "cs_secretvalue",
		"err", errors.New("token "+jwt+" for "+email+" is not valid"),
		"identifiers", []string{email, "idn_01JX"},
		slog.Group("nested", slog.String("to", email), slog.Group("deep", slog.String("otp", code))),
		"tenant", "ten_01JXAMPLE", "flow", "flw_01JX123456", "identity", "idn_01JX", "count", 123456,
		"trace", "4bf92f3577b34da6a3ce929d0e0e4736",
	)
	out := buf.String()
	for _, secret := range []string{email, jwt, key, code, "cs_secretvalue", "whsec_abc123", "eyJ"} {
		if strings.Contains(out, secret) {
			t.Errorf("the log has %q: %s", secret, out)
		}
	}
	for _, keep := range []string{"ten_01JXAMPLE", "flw_01JX123456", "idn_01JX", "4bf92f3577b34da6a3ce929d0e0e4736", `"count":123456`} {
		if !strings.Contains(out, keep) {
			t.Errorf("the log has no %q: %s", keep, out)
		}
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("not JSON: %v: %s", err, out)
	}
	if m["email"] != telemetry.Redacted || m["msg"] != "sign-in of [redacted] with code [redacted]" {
		t.Fatalf("record %v", m)
	}
}

func TestContextAttributes(t *testing.T) {
	tp := sdktrace.NewTracerProvider()
	defer func() { _ = tp.Shutdown(context.Background()) }()
	otel.SetTracerProvider(tp)

	var buf bytes.Buffer
	log := slog.New(telemetry.NewLogHandler(&buf, slog.LevelDebug))
	var problem []byte
	h := httpx.Trace(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := tenant.WithTenant(r.Context(), &store.Tenant{ID: "ten_01CTX"})
		log.InfoContext(ctx, "in the handler")
		rec := httptest.NewRecorder()
		httpx.WriteProblem(rec, r, httpx.E(httpx.ErrNotFound, ""))
		problem = rec.Body.Bytes()
		w.WriteHeader(http.StatusNotFound)
	}))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("not JSON: %v: %s", err, buf.String())
	}
	parts := strings.Split(w.Header().Get("traceparent"), "-")
	if len(parts) != 4 || parts[1] != "4bf92f3577b34da6a3ce929d0e0e4736" || parts[2] == "00f067aa0ba902b7" {
		t.Fatalf("traceparent %q", w.Header().Get("traceparent"))
	}
	if m["trace_id"] != parts[1] || m["span_id"] != parts[2] || m["tenant_id"] != "ten_01CTX" {
		t.Fatalf("record %v, traceparent %v", m, parts)
	}
	var p struct {
		TraceID string `json:"trace_id"`
	}
	if err := json.Unmarshal(problem, &p); err != nil || p.TraceID != parts[1] {
		t.Fatalf("problem %s", problem)
	}
}

func TestFlowStep(t *testing.T) {
	telemetry.FlowStep("registration", "profile", telemetry.ResultInvalid)
	telemetry.FlowStep("registration", "profile", "unknown")
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != "oathid_flow_steps_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := ""
			for _, l := range m.GetLabel() {
				labels += l.GetName() + "=" + l.GetValue() + ","
			}
			got[labels] = m.GetCounter().GetValue()
		}
	}
	if got["result=invalid,step=profile,type=registration,"] != 1 || got["result=error,step=profile,type=registration,"] != 1 {
		t.Fatalf("series %v", got)
	}
}

func recorder(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	return rec
}

// TestOutboundTraceparent does a check that the hooks client sends the
// traceparent of a client span that is a child of the caller span.
func TestOutboundTraceparent(t *testing.T) {
	rec := recorder(t)
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("traceparent")
	}))
	defer srv.Close()
	ctx, parent := otel.Tracer("test").Start(context.Background(), "parent")
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/hook?secret=x", nil)
	resp, err := hooks.OutboundClient(outbound.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}), 0).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	parent.End()
	var client sdktrace.ReadOnlySpan
	for _, s := range rec.Ended() {
		if s.Name() == "HTTP POST" {
			client = s
		}
	}
	if client == nil || client.Parent().SpanID() != parent.SpanContext().SpanID() {
		t.Fatalf("no client span with the parent: %v", rec.Ended())
	}
	want := "00-" + client.SpanContext().TraceID().String() + "-" + client.SpanContext().SpanID().String() + "-01"
	if got != want {
		t.Fatalf("traceparent %q, want %q", got, want)
	}
	for _, a := range client.Attributes() {
		if strings.Contains(a.Value.Emit(), "secret") || strings.Contains(a.Value.Emit(), "/hook") {
			t.Fatalf("the span has the URL: %v", a)
		}
	}
}

// TestQueryAndOutboxSpans does a check that a query in a traced operation has a
// db.query span without the argument values, and that the worker makes an
// outbox.deliver span for each entry.
func TestQueryAndOutboxSpans(t *testing.T) {
	s := storetest.New(t)
	rec := recorder(t)
	ctx := context.Background()

	pctx, parent := otel.Tracer("test").Start(ctx, "parent")
	if _, err := s.Q().GetTenantBySlug(pctx, "secret-slug-value"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get tenant: %v", err)
	}
	parent.End()
	var q sdktrace.ReadOnlySpan
	for _, sp := range rec.Ended() {
		if sp.Name() == "db.query" && sp.Parent().SpanID() == parent.SpanContext().SpanID() {
			q = sp
		}
	}
	if q == nil {
		t.Fatalf("no db.query span: %v", rec.Ended())
	}
	attrs := map[string]string{}
	for _, a := range q.Attributes() {
		attrs[string(a.Key)] = a.Value.Emit()
	}
	if attrs["db.system"] != "postgresql" || !strings.Contains(attrs["db.query.text"], "tenants") ||
		strings.Contains(attrs["db.query.text"], "secret-slug-value") {
		t.Fatalf("attributes %v", attrs)
	}

	km := keys.NewManager(s, storetest.MasterKey(t))
	tn := &store.Tenant{Slug: "spans", Name: "Spans", Issuer: "http://localhost:9999/t/spans", UIURL: "http://localhost:9999"}
	if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, tn) }); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(events.Email{To: email, Subject: "s", Text: "t"})
	if err := s.Q().InsertOutbox(ctx, &store.OutboxEntry{TenantID: tn.ID, ID: id.New(id.Outbox), Kind: store.OutboxEmail, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	w := events.NewWorker(events.WorkerConfig{Store: s, Console: true, Out: io.Discard})
	if n, err := w.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("worker: %d %v", n, err)
	}
	var deliver sdktrace.ReadOnlySpan
	for _, sp := range rec.Ended() {
		if sp.Name() == "outbox.deliver" {
			deliver = sp
		}
	}
	if deliver == nil {
		t.Fatal("no outbox.deliver span")
	}
	attrs = map[string]string{}
	for _, a := range deliver.Attributes() {
		attrs[string(a.Key)] = a.Value.Emit()
	}
	if attrs["oathid.outbox.kind"] != store.OutboxEmail || attrs["oathid.tenant_id"] != tn.ID {
		t.Fatalf("attributes %v", attrs)
	}
}
