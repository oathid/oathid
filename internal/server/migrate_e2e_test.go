package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/telemetry"
	"github.com/oathid/oathid/internal/tenant"
)

// TestMigrateCredentialE2E is the acceptance criterion "an end-to-end test with a test
// hook: an unknown identifier with the correct password makes the identity and signs
// in". The server runs in the dev role, thus the Admin API accepts the http URL of the
// test hook. The test hook is an earlier store with one account. The identifier of the
// new identity has the source import. The test also makes an incorrect password, a
// hook failure and a result that OathID cannot use. Then these items do not contain
// the password:
//
//   - The log lines (level debug), the trace attributes and the metrics
//   - The audit events, the outbox entries, the flows, the risk signals, the
//     sessions and the identities
//
// The log lines, the trace attributes and the metrics also do not contain the
// identifiers.
func TestMigrateCredentialE2E(t *testing.T) {
	buf := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(telemetry.NewLogHandler(buf, slog.LevelDebug)))
	t.Cleanup(func() { slog.SetDefault(old) })
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		_ = tp.Shutdown(context.Background())
	})

	// The values have no part in common with other values of the test.
	const (
		legacy  = "Qz7-Vellum-Orchid-Lantern-91"
		wrong   = "Qz7-Vellum-Orchid-Lantern-19"
		account = "early.adopter@example.com"
		unusual = "zr4.unusual@example.com"
		failing = "fx9.failing@example.com"
	)
	var calls atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		data, _ := io.ReadAll(r.Body)
		var body struct {
			Identifier struct{ Value string } `json:"identifier"`
			Password   string                 `json:"password"`
		}
		_ = json.Unmarshal(data, &body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case body.Identifier.Value == failing:
			w.WriteHeader(http.StatusBadGateway)
		case body.Identifier.Value == unusual:
			_, _ = w.Write([]byte(`{"action":"migrate","identity":{"traits":{"email":"` + unusual + `","shoe_size":44},` +
				`"identifiers":[{"type":"email","value":"` + unusual + `","verified":true}]}}`))
		case body.Identifier.Value != account:
			_, _ = w.Write([]byte(`{"action":"not_found"}`))
		case body.Password != legacy:
			_, _ = w.Write([]byte(`{"action":"reject"}`))
		default:
			_, _ = w.Write([]byte(`{"action":"migrate","identity":{"traits":{"email":"` + account + `","name":"Early Adopter"},` +
				`"identifiers":[{"type":"email","value":"` + account + `","verified":true}]}}`))
		}
	}))
	defer hook.Close()

	// The hook server listens on the loopback address.
	e := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, Dev: true, OutboundAllowedNetworks: "127.0.0.1/32"})
	ctx := context.Background()
	def, err := e.s.Q().GetFlowDefinition(ctx, e.tn.ID, "sign_in")
	if err != nil {
		t.Fatal(err)
	}
	def.Definition.Methods = []string{"passkey", "email_code", "password"}
	def.Definition.RegistrationEnabled = true
	if err := e.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}

	// The hook from the Admin API.
	adm := map[string]string{"Authorization": "Bearer " + devKey}
	resp, body := e.do("GET", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID, nil, adm)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("read the tenant: %d %s", resp.StatusCode, body)
	}
	adm["If-Match"] = resp.Header.Get("ETag")
	adm["Content-Type"] = "application/merge-patch+json"
	patch := `{"settings":{"hooks":{"migrate_credential":{"url":"` + hook.URL + `/migrate","timeout_ms":1000,` +
		`"failure_policy":"fail_closed","secret":"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"}}}}`
	resp, body = e.do("PATCH", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID, strings.NewReader(patch), adm)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"migrate_credential":{"url":"`+hook.URL+`/migrate"`) {
		t.Fatalf("update the tenant: %d %s", resp.StatusCode, body)
	}

	type run struct{ flowID, csrf string }
	start := func(identifier string) run {
		t.Helper()
		e.newBrowser()
		var f flowResp
		if st := e.jsonDo("POST", e.pub.URL+"/v1/flows", map[string]any{"type": "sign_in", "client_id": tenant.DevClientID}, nil, &f); st != http.StatusCreated {
			t.Fatalf("start: %d", st)
		}
		r := run{flowID: f.ID, csrf: f.CSRFToken}
		f = flowResp{}
		st := e.jsonDo("POST", e.pub.URL+"/v1/flows/"+r.flowID+"/submit", map[string]any{"step": "identifier",
			"values": map[string]any{"identifier": identifier, "method": "password"}}, map[string]string{"X-OathID-CSRF": r.csrf}, &f)
		if st != http.StatusOK || f.Step == nil || f.Step.Name != "password" {
			t.Fatalf("identifier %s: %d %+v", identifier, st, f)
		}
		return r
	}
	submit := func(r run, pw string, want int) map[string]any {
		t.Helper()
		var out map[string]any
		st := e.jsonDo("POST", e.pub.URL+"/v1/flows/"+r.flowID+"/submit", map[string]any{"step": "password",
			"values": map[string]any{"password": pw}}, map[string]string{"X-OathID-CSRF": r.csrf}, &out)
		if st != want {
			t.Fatalf("password: status %d, want %d: %v", st, want, out)
		}
		return out
	}
	stepKey := func(out map[string]any) string {
		t.Helper()
		st, _ := out["step"].(map[string]any)
		msgs, _ := st["messages"].([]any)
		if len(msgs) != 1 {
			t.Fatalf("messages %v", out)
		}
		return msgs[0].(map[string]any)["key"].(string)
	}

	// An incorrect password, then the correct password in the same flow.
	r := start(account)
	if k := stepKey(submit(r, wrong, http.StatusBadRequest)); k != "error.password_invalid" {
		t.Fatalf("incorrect password: %s", k)
	}
	if out := submit(r, legacy, http.StatusOK); out["state"] != "completed" {
		t.Fatalf("sign-in: %v", out)
	}
	idf, err := e.s.Q().FindSignInIdentifier(ctx, e.tn.ID, "email", account)
	if err != nil || !idf.Verified || idf.Source != store.IdentifierSourceImport {
		t.Fatalf("identifier %+v %v", idf, err)
	}
	if st := e.jsonDo("GET", e.pub.URL+"/v1/session", nil, nil, nil); st != http.StatusOK {
		t.Fatalf("session: %d", st)
	}
	// The next sign-in does not call the hook.
	if out := submit(start(account), legacy, http.StatusOK); out["state"] != "completed" || calls.Load() != 2 {
		t.Fatalf("second sign-in: %d calls: %v", calls.Load(), out)
	}
	// A hook failure, and a result that the identity schema does not accept.
	for _, id := range []string{failing, unusual} {
		if k := stepKey(submit(start(id), legacy, http.StatusBadRequest)); k != "error.sign_in_unavailable" {
			t.Fatalf("%s: %s", id, k)
		}
	}

	_, metrics := e.do("GET", e.adm.URL+"/metrics", nil, nil)
	var spans []string
	for _, s := range rec.Ended() {
		for _, a := range s.Attributes() {
			spans = append(spans, string(a.Key)+"="+a.Value.Emit())
		}
	}
	sources := map[string]string{"logs": buf.String(), "metrics": string(metrics), "spans": strings.Join(spans, "\n")}
	for _, table := range []string{"audit_events", "outbox", "flows", "risk_signals", "sessions", "identities"} {
		var text string
		if err := e.s.Pool().QueryRow(ctx, `SELECT coalesce(string_agg(t::text, ' '), '') FROM `+table+` t`).Scan(&text); err != nil {
			t.Fatal(err)
		}
		sources[table] = text
	}
	if !strings.Contains(sources["logs"], "hook failed") || !strings.Contains(sources["logs"], "migrate_credential result not used") ||
		!strings.Contains(sources["spans"], "server.address=127.0.0.1") || !strings.Contains(sources["audit_events"], "identity.created") {
		t.Fatal("the test did not get the logs, the spans or the audit events")
	}
	for name, text := range sources {
		for _, pw := range []string{legacy, wrong} {
			if strings.Contains(text, pw) {
				t.Errorf("%s contains a password", name)
			}
		}
		if name == "logs" || name == "spans" || name == "metrics" {
			for _, v := range []string{account, unusual, failing, "Early Adopter"} {
				if strings.Contains(text, v) {
					t.Errorf("%s contains the value %s", name, v)
				}
			}
		}
	}
}
