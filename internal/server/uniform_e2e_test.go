package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// queryLog records the SQL text of each db.query span. The store makes one span for
// each query of a request, without the argument values.
type queryLog struct{ rec *tracetest.SpanRecorder }

// of returns the SQL text of the queries of the request of resp, in their sequence.
// The traceparent header of the response gives the trace of the request.
func (l queryLog) of(t *testing.T, resp *http.Response) []string {
	t.Helper()
	parts := strings.Split(resp.Header.Get("traceparent"), "-")
	if len(parts) != 4 {
		t.Fatalf("traceparent %q", resp.Header.Get("traceparent"))
	}
	var out []string
	for _, s := range l.rec.Ended() {
		if s.Name() != "db.query" || s.SpanContext().TraceID().String() != parts[1] {
			continue
		}
		for _, a := range s.Attributes() {
			if a.Key == "db.query.text" {
				out = append(out, a.Value.AsString())
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("no queries in the trace of the request")
	}
	return out
}

// TestUniformSameQueries is the acceptance criterion "the same time" of the sign-in
// form uniform. It does not measure the wall clock time. For a known and an unknown
// identifier, each submit runs the same SQL statements in the same sequence, and gets
// the same status. The submits are these:
//
//   - The identifier step of the sign_in flow, with the email code and with the
//     password
//   - An incorrect code and an incorrect password
//   - The identifier step of the registration flow
//
// The tenant gets the value of sign_in_form from the Admin API.
func TestUniformSameQueries(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		_ = tp.Shutdown(context.Background())
	})
	log := queryLog{rec: rec}
	e := newE2E(t)
	ctx := context.Background()

	// The known identity registers with the form combined, then gets a password.
	e.signIn("known@example.com")
	idf, err := e.s.Q().FindIdentifier(ctx, e.tn.ID, "email", "known@example.com")
	if err != nil {
		t.Fatal(err)
	}
	hash, err := password.Hash(ctx, "the correct password")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(store.PasswordData{Hash: hash})
	if err := e.s.Q().CreateCredential(ctx, &store.Credential{TenantID: e.tn.ID, ID: id.New(id.Credential), IdentityID: idf.IdentityID,
		Type: store.CredentialPassword, Data: data}); err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"sign_in", "registration"} {
		def, err := e.s.Q().GetFlowDefinition(ctx, e.tn.ID, typ)
		if err != nil {
			t.Fatal(err)
		}
		def.Definition.Methods = []string{"passkey", "email_code", "password"}
		def.Definition.RegistrationEnabled = true
		if err := e.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
			t.Fatal(err)
		}
	}
	// No velocity rule adds a decision during the test.
	pol, err := e.s.Q().GetRiskPolicy(ctx, e.tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	pol.Policy.IPVelocity = store.VelocityRule{WindowSeconds: 60, DelayThreshold: 100000, BlockThreshold: 100000}
	pol.Policy.IdentifierVelocity, pol.Policy.IPIdentifiers = pol.Policy.IPVelocity, pol.Policy.IPVelocity
	pol.Policy.DelayMS = 0
	if err := e.s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
		t.Fatal(err)
	}

	// The setting from the Admin API.
	adm := map[string]string{"Authorization": "Bearer " + devKey}
	resp, body := e.do("GET", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID, nil, adm)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("read the tenant: %d %s", resp.StatusCode, body)
	}
	adm["If-Match"] = resp.Header.Get("ETag")
	adm["Content-Type"] = "application/merge-patch+json"
	resp, body = e.do("PATCH", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID, strings.NewReader(`{"settings":{"sign_in_form":"uniform"}}`), adm)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"sign_in_form":"uniform"`) {
		t.Fatalf("update the tenant: %d %s", resp.StatusCode, body)
	}

	type flow struct{ id, csrf string }
	start := func(typ string) flow {
		t.Helper()
		var f flowResp
		if st := e.jsonDo("POST", e.pub.URL+"/v1/flows", map[string]any{"type": typ, "client_id": tenant.DevClientID}, nil, &f); st != http.StatusCreated {
			t.Fatalf("start %s: %d", typ, st)
		}
		return flow{f.ID, f.CSRFToken}
	}
	// submit returns the status and the SQL statements of the submit.
	submit := func(f flow, step string, values map[string]any) (int, []string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"step": step, "values": values})
		resp, _ := e.do("POST", e.pub.URL+"/v1/flows/"+f.id+"/submit", bytes.NewReader(b),
			map[string]string{"Content-Type": "application/json", "X-OathID-CSRF": f.csrf})
		return resp.StatusCode, log.of(t, resp)
	}
	type run struct {
		status []int
		sql    [][]string
	}
	record := func(r *run, st int, sql []string) {
		r.status, r.sql = append(r.status, st), append(r.sql, sql)
	}
	steps := []string{"sign_in identifier email_code", "sign_in code", "sign_in identifier password", "sign_in password", "registration identifier"}
	var runs [2]run
	for i, email := range []string{"known@example.com", "unknown@example.com"} {
		jar, _ := cookiejar.New(nil)
		e.client = &http.Client{Jar: jar, CheckRedirect: e.client.CheckRedirect}
		r := &runs[i]
		f := start("sign_in")
		st, sql := submit(f, "identifier", map[string]any{"identifier": email, "method": "email_code"})
		record(r, st, sql)
		st, sql = submit(f, "code", map[string]any{"code": "abcdef"})
		record(r, st, sql)
		f = start("sign_in")
		st, sql = submit(f, "identifier", map[string]any{"identifier": email, "method": "password"})
		record(r, st, sql)
		st, sql = submit(f, "password", map[string]any{"password": "an incorrect password"})
		record(r, st, sql)
		f = start("registration")
		st, sql = submit(f, "identifier", map[string]any{"identifier": email, "method": "email_code"})
		record(r, st, sql)
	}
	if !slices.Equal(runs[0].status, []int{200, 400, 200, 400, 200}) || !slices.Equal(runs[0].status, runs[1].status) {
		t.Fatalf("status: known %v, unknown %v", runs[0].status, runs[1].status)
	}
	for i, name := range steps {
		if !slices.Equal(runs[0].sql[i], runs[1].sql[i]) {
			t.Errorf("%s: the queries are different\nknown:\n%s\nunknown:\n%s", name,
				strings.Join(runs[0].sql[i], "\n"), strings.Join(runs[1].sql[i], "\n"))
		}
	}
}
