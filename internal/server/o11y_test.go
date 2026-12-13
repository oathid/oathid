package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/telemetry"
)

// TestMetricsSeries does a check that /metrics of the admin listener has each
// series of record 0020 after the test exercises them.
func TestMetricsSeries(t *testing.T) {
	e := newE2E(t)
	ctx := context.Background()

	// A request and an error response.
	e.do("GET", e.pub.URL+"/health/live", nil, nil)
	e.do("GET", e.pub.URL+"/v1/flows/flw_doesnotexist", nil, nil)
	// A flow step.
	telemetry.FlowStep("login", "identifier", telemetry.ResultOK)
	// A risk decision: 5 different identifiers from one IP give delay.
	rk := risk.New(e.s)
	decided := false
	for i := 0; i < 8; i++ {
		d, err := rk.Evaluate(ctx, e.tn, risk.Input{Operation: risk.OpFlowSubmit, IP: "203.0.113.77",
			Identifier: "metrics" + string(rune('a'+i)) + "@example.com", FlowID: "flw_metrics"})
		if err != nil {
			t.Fatal(err)
		}
		if d.Action != risk.Allow {
			decided = true
		}
	}
	if !decided {
		t.Fatal("no risk decision")
	}
	// A token (authorization_code).
	if tok := e.signIn("metrics@example.com"); tok["access_token"] == nil {
		t.Fatalf("token %v", tok)
	}
	// An outbox entry: the console worker delivers the emails of the sign-in.
	payload, _ := json.Marshal(events.Email{To: "x@example.com", Subject: "s", Text: "t"})
	if err := e.s.Q().InsertOutbox(ctx, &store.OutboxEntry{TenantID: e.tn.ID, ID: id.New(id.Outbox), Kind: store.OutboxEmail, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	w := events.NewWorker(events.WorkerConfig{Store: e.s, Console: true, Out: io.Discard})
	if n, err := w.RunOnce(ctx); err != nil || n == 0 {
		t.Fatalf("worker: %d %v", n, err)
	}

	_, body := e.do("GET", e.adm.URL+"/metrics", nil, nil)
	text := string(body)
	if !strings.Contains(text, "oathid_build_info") {
		t.Logf("metrics: %.2000s", text)
	}
	for _, want := range []string{
		`oathid_http_requests_total{listener="public",route="/health/live",status="200"}`,
		`oathid_http_request_duration_seconds_count{listener="public",route="/health/live"}`,
		`oathid_http_errors_total{listener="public",`,
		`oathid_flow_steps_total{result="ok",step="identifier",type="login"}`,
		`oathid_risk_decisions_total{action="delay",cause="ip_identifiers"}`,
		`oathid_tokens_issued_total{grant="authorization_code"}`,
		`oathid_tokens_issued_total{grant="client_credentials"}`,
		`oathid_outbox_pending{kind="email"}`,
		`oathid_outbox_pending{kind="webhook"}`,
		`oathid_outbox_failures_total{kind="webhook"}`,
		`oathid_outbox_delivered_total{kind="email"}`,
		`oathid_db_pool_acquired_connections`,
		`oathid_db_pool_idle_connections`,
		`oathid_db_pool_total_connections`,
		`oathid_db_pool_max_connections`,
		`oathid_db_pool_acquire_wait_seconds_total`,
		`oathid_build_info{commit="none",date="unknown",version="dev"} 1`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("/metrics has no %s", want)
		}
	}
	for _, zero := range []string{
		`oathid_tokens_issued_total{grant="authorization_code"} 0`,
		`oathid_outbox_delivered_total{kind="email"} 0`,
		`oathid_risk_decisions_total{action="delay",cause="ip_identifiers"} 0`,
	} {
		if strings.Contains(text, zero+"\n") {
			t.Errorf("/metrics has %s: the event did not count", zero)
		}
	}
}

// syncBuffer is a buffer for the logs of the server goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestTraceIDAgrees does a check that the incoming traceparent, the response
// traceparent, the trace_id of a problem and the trace_id of the log line agree.
func TestTraceIDAgrees(t *testing.T) {
	e := newE2E(t)
	shutdown, err := telemetry.Setup(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })
	buf := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(telemetry.NewLogHandler(buf, slog.LevelDebug)))
	t.Cleanup(func() { slog.SetDefault(old) })

	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	resp, body := e.do("GET", e.pub.URL+"/v1/flows/flw_doesnotexist", nil,
		map[string]string{"traceparent": "00-" + traceID + "-00f067aa0ba902b7-01"})
	if resp.StatusCode < 400 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	tp := resp.Header.Get("traceparent")
	parts := strings.Split(tp, "-")
	if len(parts) != 4 || parts[1] != traceID || parts[2] == "00f067aa0ba902b7" {
		t.Fatalf("response traceparent %q", tp)
	}
	var problem struct {
		TraceID string `json:"trace_id"`
	}
	if err := json.Unmarshal(body, &problem); err != nil || problem.TraceID != traceID {
		t.Fatalf("problem trace_id %q (%v): %s", problem.TraceID, err, body)
	}
	var line map[string]any
	deadline := time.Now().Add(2 * time.Second)
	for line == nil && time.Now().Before(deadline) {
		for _, l := range strings.Split(buf.String(), "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == "http request" && m["listener"] == "public" {
				line = m
			}
		}
		if line == nil {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if line == nil {
		t.Fatalf("no request log line: %s", buf.String())
	}
	if line["trace_id"] != traceID || line["span_id"] != parts[2] {
		t.Fatalf("log line %v, response traceparent %s", line, tp)
	}
	if line["route"] == nil || line["status"] == nil {
		t.Fatalf("log line %v", line)
	}
	// The request log line has the tenant of the request.
	if line["tenant_id"] != e.tn.ID {
		t.Fatalf("log line tenant_id %v, want %s", line["tenant_id"], e.tn.ID)
	}
}
