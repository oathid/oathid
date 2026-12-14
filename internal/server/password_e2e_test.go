package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/telemetry"
	"github.com/oathid/oathid/internal/tenant"
)

// TestPasswordNotInLogs registers a person with a password and signs in with an
// incorrect and a correct password, with the log level debug. No log line, no metric,
// no audit event, no outbox entry, no flow and no risk signal contains a password.
func TestPasswordNotInLogs(t *testing.T) {
	e := newE2E(t)
	buf := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(telemetry.NewLogHandler(buf, slog.LevelDebug)))
	t.Cleanup(func() { slog.SetDefault(old) })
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
	// The passwords have no part in common with other values of the test.
	const correct, wrong, short = "Qz7-Vellum-Orchid-Lantern-91", "Qz7-Vellum-Orchid-Lantern-19", "Pk4-Mosaic"
	type run struct {
		flowID, csrf string
	}
	start := func() run {
		t.Helper()
		var f flowResp
		if st := e.jsonDo("POST", e.pub.URL+"/v1/flows", map[string]any{"type": "sign_in", "client_id": tenant.DevClientID}, nil, &f); st != http.StatusCreated {
			t.Fatalf("start: %d", st)
		}
		return run{flowID: f.ID, csrf: f.CSRFToken}
	}
	submit := func(r run, step string, values map[string]any, want int) flowResp {
		t.Helper()
		var f flowResp
		st := e.jsonDo("POST", e.pub.URL+"/v1/flows/"+r.flowID+"/submit", map[string]any{"step": step, "values": values},
			map[string]string{"X-OathID-CSRF": r.csrf}, &f)
		if st != want {
			t.Fatalf("%s: status %d, want %d: %+v", step, st, want, f)
		}
		return f
	}

	// The registration with a password.
	r := start()
	submit(r, "identifier", map[string]any{"identifier": "logs@example.com", "method": "password"}, http.StatusOK)
	if f := submit(r, "code", map[string]any{"code": e.latestCode()}, http.StatusOK); f.Step == nil || f.Step.Name != "password_create" {
		t.Fatalf("code: %+v", f)
	}
	submit(r, "password_create", map[string]any{"password": short}, http.StatusBadRequest)
	submit(r, "password_create", map[string]any{"password": correct}, http.StatusOK)

	// The sign-in with an incorrect and the correct password.
	e.newBrowser()
	r = start()
	submit(r, "identifier", map[string]any{"identifier": "logs@example.com", "method": "password"}, http.StatusOK)
	submit(r, "password", map[string]any{"password": wrong}, http.StatusBadRequest)
	if f := submit(r, "password", map[string]any{"password": correct}, http.StatusOK); f.State != "completed" {
		t.Fatalf("sign-in: %+v", f)
	}

	// A hash that is not valid writes a warning.
	idf, err := e.s.Q().FindIdentifier(ctx, e.tn.ID, "email", "logs@example.com")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(store.PasswordData{Hash: "$argon2id$v=19$m=1,t=1,p=1$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5"})
	if _, err := e.s.Pool().Exec(ctx, `UPDATE credentials SET data = $3 WHERE tenant_id = $1 AND identity_id = $2 AND type = 'password'`,
		e.tn.ID, idf.IdentityID, data); err != nil {
		t.Fatal(err)
	}
	e.newBrowser()
	r = start()
	submit(r, "identifier", map[string]any{"identifier": "logs@example.com", "method": "password"}, http.StatusOK)
	submit(r, "password", map[string]any{"password": correct}, http.StatusBadRequest)
	if !strings.Contains(buf.String(), "password hash not valid") {
		t.Fatalf("no warning in the logs: %s", buf.String())
	}

	_, metrics := e.do("GET", e.adm.URL+"/metrics", nil, nil)
	sources := map[string]string{"logs": buf.String(), "metrics": string(metrics)}
	for _, table := range []string{"audit_events", "outbox", "flows", "risk_signals", "sessions"} {
		var text string
		if err := e.s.Pool().QueryRow(ctx, `SELECT coalesce(string_agg(t::text, ' '), '') FROM `+table+` t`).Scan(&text); err != nil {
			t.Fatal(err)
		}
		sources[table] = text
	}
	if !strings.Contains(sources["logs"], "http request") || !strings.Contains(sources["audit_events"], "credential.added") {
		t.Fatal("the test did not get the logs or the audit events")
	}
	for name, text := range sources {
		for _, pw := range []string{correct, wrong, short} {
			if strings.Contains(text, pw) {
				t.Errorf("%s contains a password", name)
			}
		}
		if strings.Contains(text, "$argon2id$") {
			t.Errorf("%s contains a password hash", name)
		}
	}
}
