package flow

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-jose/go-jose/v4"

	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

type fakeIssuer struct{ last NativeAuth }

func (f *fakeIssuer) IssueNativeCode(ctx context.Context, q *store.Q, t *store.Tenant, c *store.Client, s *store.Session, a NativeAuth) (string, error) {
	f.last = a
	return "code_for_" + s.ID, nil
}

type harness struct {
	t      *testing.T
	s      *store.Store
	km     *keys.Manager
	ten    *store.Tenant
	eng    *Engine
	srv    *httptest.Server
	issuer *fakeIssuer
}

// newHarness makes a test server behind a trusted proxy on the loopback address: a
// browser sets its client address with X-Forwarded-For.
func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessTrusting(t, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
}

// newHarnessTrusting makes a test server with the trusted proxies.
func newHarnessTrusting(t *testing.T, trusted []netip.Prefix) *harness {
	t.Helper()
	s := storetest.New(t)
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	ctx := context.Background()
	domain := "localhost:8000"
	ten := &store.Tenant{Slug: "acme", Name: "Acme", Domain: &domain, Issuer: "http://localhost:8000", UIURL: "http://localhost:8000"}
	err := s.Tx(ctx, func(q *store.Q) error {
		if err := tenant.Create(ctx, q, km, ten); err != nil {
			return err
		}
		for _, c := range []*store.Client{
			{TenantID: ten.ID, ID: "cli_app", Name: "App", FirstParty: true,
				RedirectURIs: []string{"http://localhost:3001/callback"}, AllowedOrigins: []string{"http://localhost:3002"},
				GrantTypes: []string{"authorization_code", "refresh_token"}, Scopes: []string{"openid", "email"},
				TokenEndpointAuthMethod: "none", IDTokenAlg: "RS256"},
			{TenantID: ten.ID, ID: "cli_third", Name: "Third", FirstParty: false,
				RedirectURIs: []string{"http://localhost:4000/callback"},
				GrantTypes:   []string{"authorization_code"}, Scopes: []string{"openid"},
				TokenEndpointAuthMethod: "none", IDTokenAlg: "RS256"},
		} {
			if err := q.CreateClient(ctx, c); err != nil {
				return err
			}
		}
		pol := store.DefaultRiskPolicy()
		pol.IPVelocity = store.VelocityRule{WindowSeconds: 60, DelayThreshold: 100000, BlockThreshold: 100000}
		pol.IdentifierVelocity = pol.IPVelocity
		pol.IPIdentifiers = pol.IPVelocity
		pol.DelayMS = 0
		// Many tests sign in one person more than 3 times: no wait between codes.
		free := 1000
		pol.CodeGuessing.FreeCodes = &free
		return q.PutRiskPolicy(ctx, &store.RiskPolicy{TenantID: ten.ID, Policy: pol}, 0)
	})
	if err != nil {
		t.Fatal(err)
	}
	ten, err = s.Q().GetTenant(ctx, ten.ID)
	if err != nil {
		t.Fatal(err)
	}
	eng := New(Deps{
		Store: s, Tenants: tenant.NewResolver(s, ""), Sessions: session.New(s), Keys: km, Risk: risk.New(s), Hooks: hooks.New(mk, loopbackPolicy),
	})
	iss := &fakeIssuer{}
	eng.SetCodeIssuer(iss)
	r := chi.NewRouter()
	r.Use(httpx.ClientAddress(trusted, nil))
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(tenant.WithTenant(req.Context(), ten)))
		})
	})
	r.Route("/v1", eng.Routes)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return &harness{t: t, s: s, km: km, ten: ten, eng: eng, srv: srv, issuer: iss}
}

// browser is a test user agent with a cookie jar.
type browser struct {
	h    *harness
	c    *http.Client
	csrf string
	tok  string
	// ip is the client address that the browser sends in X-Forwarded-For. The test
	// server of newHarness trusts it, because the peer is a trusted proxy.
	ip string
}

func (h *harness) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{h: h, c: &http.Client{Jar: jar}}
}

type result struct {
	status int
	header http.Header
	body   map[string]any
	raw    []byte
}

func (b *browser) do(method, path string, body any, hdr map[string]string) result {
	b.h.t.Helper()
	var rd io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			b.h.t.Fatal(err)
		}
		rd = bytes.NewReader(buf)
	}
	req, err := http.NewRequest(method, b.h.srv.URL+path, rd)
	if err != nil {
		b.h.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if b.ip != "" {
		req.Header.Set("X-Forwarded-For", b.ip)
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := result{status: resp.StatusCode, header: resp.Header, raw: raw}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out.body)
	}
	return out
}

func (b *browser) start(body map[string]any) result {
	b.h.t.Helper()
	res := b.do("POST", "/v1/flows", body, nil)
	if res.status == http.StatusCreated {
		if v, ok := res.body["csrf_token"].(string); ok {
			b.csrf = v
		}
		if v, ok := res.body["flow_token"].(string); ok {
			b.tok = v
		}
	}
	return res
}

func (b *browser) headers() map[string]string {
	h := map[string]string{}
	if b.csrf != "" {
		h[csrfHeader] = b.csrf
	}
	if b.tok != "" {
		h[tokenHeader] = b.tok
	}
	return h
}

func (b *browser) submit(flowID, step string, values map[string]any) result {
	b.h.t.Helper()
	return b.do("POST", "/v1/flows/"+flowID+"/submit", map[string]any{"step": step, "values": values}, b.headers())
}

func (h *harness) lastCode() string {
	h.t.Helper()
	es, err := h.s.Q().ListOutbox(context.Background(), h.ten.ID, store.OutboxEmail, 1)
	if err != nil {
		h.t.Fatal(err)
	}
	if len(es) == 0 {
		h.t.Fatal("no email in the outbox")
	}
	var m struct {
		To   string `json:"to"`
		Code string `json:"code"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(es[0].Payload, &m); err != nil {
		h.t.Fatal(err)
	}
	if !strings.Contains(m.Text, "Your code is "+m.Code+".") {
		h.t.Fatalf("email text: %q", m.Text)
	}
	return m.Code
}

func (h *harness) emailCount() int {
	es, err := h.s.Q().ListOutbox(context.Background(), h.ten.ID, store.OutboxEmail, 100)
	if err != nil {
		h.t.Fatal(err)
	}
	return len(es)
}

func stepOf(t *testing.T, res result) (string, []any) {
	t.Helper()
	st, ok := res.body["step"].(map[string]any)
	if !ok {
		t.Fatalf("no step: %s", res.raw)
	}
	nodes, _ := st["nodes"].([]any)
	return st["name"].(string), nodes
}

func nodeByName(nodes []any, typ, name string) map[string]any {
	for _, n := range nodes {
		m := n.(map[string]any)
		if m["type"] == typ && m["name"] == name {
			return m
		}
	}
	return nil
}

func nodeMessageKey(nodes []any, typ, name string) string {
	n := nodeByName(nodes, typ, name)
	if n == nil {
		return ""
	}
	msgs, _ := n["messages"].([]any)
	if len(msgs) == 0 {
		return ""
	}
	return msgs[0].(map[string]any)["key"].(string)
}

func expectStatus(t *testing.T, res result, status int, code string) {
	t.Helper()
	if res.status != status {
		t.Fatalf("status %d, want %d: %s", res.status, status, res.raw)
	}
	if code != "" && res.body["code"] != code {
		t.Fatalf("code %v, want %s: %s", res.body["code"], code, res.raw)
	}
}

func TestRegistrationWithEmailCode(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app", "return_to": "http://localhost:3001/home"})
	expectStatus(t, res, http.StatusCreated, "")
	if res.body["state"] != "active" || res.body["mode"] != "browser" || res.body["result"] != nil || b.csrf == "" {
		t.Fatalf("start: %s", res.raw)
	}
	if _, found := res.body["flow_token"]; found {
		t.Fatal("browser flow has a flow_token")
	}
	if !strings.Contains(res.header.Get("Set-Cookie"), "oathid_flow=") || !strings.Contains(res.header.Get("Set-Cookie"), "HttpOnly") {
		t.Fatalf("flow cookie: %q", res.header.Get("Set-Cookie"))
	}
	flowID := res.body["id"].(string)
	name, nodes := stepOf(t, res)
	if name != "identifier" {
		t.Fatalf("step %s", name)
	}
	in := nodeByName(nodes, "input", "identifier")
	if in == nil || in["attributes"].(map[string]any)["autocomplete"] != "username webauthn" || in["required"] != true {
		t.Fatalf("identifier node: %v", in)
	}
	pk := nodeByName(nodes, "passkey", "passkey")
	if pk == nil || pk["ceremony"] != "get" || pk["mediation"] != "conditional" {
		t.Fatalf("passkey node: %v", pk)
	}
	opts := pk["options"].(map[string]any)
	if opts["rpId"] != "localhost" || opts["challenge"] == "" || opts["challenge"] == nil {
		t.Fatalf("passkey options: %v", opts)
	}
	if nodeByName(nodes, "button", "method")["value"] != "email_code" {
		t.Fatal("no email_code button")
	}

	// GET returns the same step and the CSRF token.
	got := b.do("GET", "/v1/flows/"+flowID, nil, nil)
	expectStatus(t, got, http.StatusOK, "")
	if got.body["csrf_token"] != b.csrf {
		t.Fatal("GET has a different csrf_token")
	}

	// A submit without the CSRF header.
	noCSRF := b.do("POST", "/v1/flows/"+flowID+"/submit", map[string]any{"step": "identifier", "values": map[string]any{}}, nil)
	expectStatus(t, noCSRF, http.StatusForbidden, "csrf_invalid")

	// A different browser has no binding.
	other := h.browser()
	expectStatus(t, other.do("GET", "/v1/flows/"+flowID, nil, nil), http.StatusForbidden, "forbidden")
	expectStatus(t, b.do("GET", "/v1/flows/flw_00000000000000000000000000", nil, nil), http.StatusNotFound, "not_found")

	// A submit for a different step.
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": "123456"}), http.StatusConflict, "step_mismatch")

	// An identifier that is not an email address.
	bad := b.submit(flowID, "identifier", map[string]any{"identifier": "not-an-email", "method": "email_code"})
	expectStatus(t, bad, http.StatusBadRequest, "")
	if _, nodes := stepOf(t, bad); nodeMessageKey(nodes, "input", "identifier") != "error.identifier_invalid" {
		t.Fatalf("message: %s", bad.raw)
	}

	res = b.submit(flowID, "identifier", map[string]any{"identifier": " New@Example.com ", "method": "email_code"})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes = stepOf(t, res)
	if name != "code" {
		t.Fatalf("step %s", name)
	}
	txt := nodeByName(nodes, "text", "code_sent")["text"].(map[string]any)
	if txt["key"] != "info.code_sent" || txt["context"].(map[string]any)["address"] != "n...@example.com" {
		t.Fatalf("code_sent: %v", txt)
	}
	if nodes[2].(map[string]any)["value"] != "submit" || nodes[3].(map[string]any)["value"] != "resend" {
		t.Fatalf("code buttons: %s", res.raw)
	}
	code := h.lastCode()

	// An immediate resend is refused.
	rs := b.submit(flowID, "code", map[string]any{"action": "resend"})
	expectStatus(t, rs, http.StatusBadRequest, "")
	if msgs := rs.body["step"].(map[string]any)["messages"].([]any); len(msgs) != 1 || msgs[0].(map[string]any)["key"] != "error.resend_limit" {
		t.Fatalf("resend: %s", rs.raw)
	}

	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	bad = b.submit(flowID, "code", map[string]any{"code": wrong})
	expectStatus(t, bad, http.StatusBadRequest, "")
	if _, nodes := stepOf(t, bad); nodeMessageKey(nodes, "input", "code") != "error.code_invalid" {
		t.Fatalf("message: %s", bad.raw)
	}

	res = b.submit(flowID, "code", map[string]any{"code": code, "action": "submit"})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes = stepOf(t, res)
	if name != "passkey_enroll" {
		t.Fatalf("step %s: %s", name, res.raw)
	}
	if !strings.Contains(res.header.Get("Set-Cookie"), "oathid_session=") {
		t.Fatalf("no session cookie: %q", res.header.Get("Set-Cookie"))
	}
	pk = nodeByName(nodes, "passkey", "passkey")
	if pk == nil || pk["ceremony"] != "create" || pk["label"].(map[string]any)["key"] != "button.passkey_create" {
		t.Fatalf("passkey node: %v", pk)
	}
	copts := pk["options"].(map[string]any)
	if copts["rp"].(map[string]any)["id"] != "localhost" || copts["user"].(map[string]any)["name"] != "new@example.com" ||
		copts["authenticatorSelection"].(map[string]any)["residentKey"] != "required" {
		t.Fatalf("creation options: %v", copts)
	}

	res = b.submit(flowID, "passkey_enroll", map[string]any{"action": "skip"})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["step"] != nil {
		t.Fatalf("complete: %s", res.raw)
	}
	r := res.body["result"].(map[string]any)
	if r["type"] != "session" || r["redirect_to"] != "http://localhost:3001/home" || !strings.HasPrefix(r["session_id"].(string), "ses_") {
		t.Fatalf("result: %v", r)
	}
	expectStatus(t, b.submit(flowID, "passkey_enroll", map[string]any{"action": "skip"}), http.StatusConflict, "flow_not_active")

	// The session of the cookie.
	sres := b.do("GET", "/v1/session", nil, nil)
	expectStatus(t, sres, http.StatusOK, "")
	if sres.body["id"] != r["session_id"] || sres.body["acr"] != session.AAL1 {
		t.Fatalf("session: %s", sres.raw)
	}
	idn := sres.body["identity"].(map[string]any)
	if idn["traits"].(map[string]any)["email"] != "new@example.com" {
		t.Fatalf("traits: %v", idn)
	}
	ids := idn["identifiers"].([]any)
	if len(ids) != 1 || ids[0].(map[string]any)["verified"] != true {
		t.Fatalf("identifiers: %v", ids)
	}
	if amr := sres.body["amr"].([]any); len(amr) != 1 || amr[0] != "otp" {
		t.Fatalf("amr: %v", amr)
	}
	expectStatus(t, other.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")

	// Sign out, with the CSRF token of the session.
	csrf, _ := sres.body["csrf_token"].(string)
	if csrf == "" {
		t.Fatalf("no csrf_token: %s", sres.raw)
	}
	expectStatus(t, b.do("DELETE", "/v1/session", nil, map[string]string{csrfHeader: csrf}), http.StatusNoContent, "")
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
}

func (h *harness) createIdentity(email string) *store.Identity {
	h.t.Helper()
	ctx := context.Background()
	var ident *store.Identity
	err := h.s.Tx(ctx, func(q *store.Q) error {
		var err error
		ident, err = identity.Create(ctx, q, h.ten.ID, identity.CreateParams{
			Traits: json.RawMessage(`{"email":"` + email + `"}`), Verified: []identity.IdentifierRef{{Type: "email", Value: email}},
		})
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return ident
}

// withDefaultRisk sets the default risk policy with a delay of 1 ms, thus the
// velocity rules apply and the tests stay fast.
func (h *harness) withDefaultRisk() {
	h.t.Helper()
	ctx := context.Background()
	pol, err := h.s.Q().GetRiskPolicy(ctx, h.ten.ID)
	if err != nil {
		h.t.Fatal(err)
	}
	pol.Policy = store.DefaultRiskPolicy()
	pol.Policy.DelayMS = 1
	if err := h.s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
		h.t.Fatal(err)
	}
}

// setClock sets the clock of the submits and the clock of the risk engine to the
// constant time now. Thus each run of a test gets the same time steps and windows.
// Other requests of the engine, for example the start of a flow and the sign-in
// links, use the wall clock.
func (h *harness) setClock(now time.Time) {
	h.eng.now = func() time.Time { return now }
	h.eng.d.Risk.SetClock(func() time.Time { return now })
}

// guessRun is the result of guessCodes.
type guessRun struct {
	res     result // the last response
	guesses int    // the number of incorrect codes
	flowID  string // the flow of the last guess
	correct string // the correct code of that flow
	trace   []string
}

// guessCodes sends incorrect codes for the email address from the browser, in new
// sign-in flows, until the response is not 400 or until maxGuesses. The trace has
// the step, the status and the flow state of each response.
func (h *harness) guessCodes(b *browser, email string, maxGuesses int) guessRun {
	h.t.Helper()
	var g guessRun
	note := func(step string, res result) {
		g.res = res
		g.trace = append(g.trace, fmt.Sprintf("%s:%d:%v", step, res.status, res.body["state"]))
	}
	attempts := 0
	for g.guesses < maxGuesses {
		if g.flowID == "" || attempts == maxCodeAttempts {
			res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
			expectStatus(h.t, res, http.StatusCreated, "")
			g.flowID = res.body["id"].(string)
			note("identifier", b.submit(g.flowID, "identifier", map[string]any{"identifier": email, "method": "email_code"}))
			if g.res.status != http.StatusOK {
				return g
			}
			g.correct, attempts = h.lastCode(), 0
		}
		wrong := "000000"
		if g.correct == wrong {
			wrong = "111111"
		}
		note("code", b.submit(g.flowID, "code", map[string]any{"code": wrong}))
		g.guesses++
		attempts++
		if g.res.status != http.StatusBadRequest {
			return g
		}
		if failed := g.res.body["state"] == "failed"; failed != (attempts == maxCodeAttempts) {
			h.t.Fatalf("guess %d: flow %s", g.guesses, g.res.raw)
		}
	}
	return g
}

// riskDecisions returns the risk decisions of the audit log for the client address.
func (h *harness) riskDecisions(ip string) []map[string]any {
	h.t.Helper()
	evs, _, err := h.s.Q().ListAuditEvents(context.Background(), h.ten.ID, store.AuditFilter{Action: "risk.decision"}, store.Page{Limit: 100})
	if err != nil {
		h.t.Fatal(err)
	}
	var out []map[string]any
	for _, ev := range evs {
		if ev.IPAddress == nil || *ev.IPAddress != ip {
			continue
		}
		var det map[string]any
		if err := json.Unmarshal(ev.Details, &det); err != nil {
			h.t.Fatal(err)
		}
		det["cause_codes"] = ev.CauseCodes
		out = append(out, det)
	}
	return out
}

// hasDecision tells if a decision has the action and the cause code.
func hasDecision(ds []map[string]any, action, cause string) bool {
	for _, d := range ds {
		cc, _ := d["cause_codes"].([]string)
		if d["action"] == action && slices.Contains(cc, cause) {
			return true
		}
	}
	return false
}

// TestCodeGuessingBlocksTheSource is the attack "guesses of an email code": one
// source sends incorrect codes for one email address. Each code stops after 5
// incorrect tries, and the 10th incorrect code from the source blocks the source:
// 429 rate_limited with Retry-After, and a block decision with the cause code
// code_guessing. The identity gets no lock.
func TestCodeGuessingBlocksTheSource(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	ident := h.createIdentity("known@example.com")
	attacker := h.browser()
	attacker.ip = "203.0.113.9"
	g := h.guessCodes(attacker, "known@example.com", 20)
	res, flowID := g.res, ""
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
	if g.guesses != 10 {
		t.Fatalf("block after %d guesses, want 10: %v", g.guesses, g.trace)
	}
	if ra, _ := strconv.Atoi(res.header.Get("Retry-After")); ra < 890 || ra > 901 {
		t.Fatalf("Retry-After %q", res.header.Get("Retry-After"))
	}
	if strings.Contains(string(res.raw), "code_guessing") {
		t.Fatal("the problem shows the cause code")
	}
	ds := h.riskDecisions(attacker.ip)
	if !hasDecision(ds, "block", "code_guessing") || !hasDecision(ds, "delay", "code_guessing") {
		t.Fatalf("decisions %v", ds)
	}
	// The correct code of the last flow does not help: that code stopped after 5
	// incorrect tries, and the flow has the state failed.
	expectStatus(t, attacker.submit(g.flowID, "code", map[string]any{"code": g.correct}), http.StatusConflict, "flow_not_active")
	// The block applies to the code submits and the resends of the source, also for a
	// different identifier. The start of a flow and the identifier step stay
	// possible.
	res = attacker.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	other := res.body["id"].(string)
	expectStatus(t, attacker.submit(other, "identifier", map[string]any{"identifier": "other@example.com", "method": "email_code"}), http.StatusOK, "")
	expectStatus(t, attacker.submit(other, "code", map[string]any{"code": h.lastCode()}), http.StatusTooManyRequests, "rate_limited")
	expectStatus(t, attacker.submit(other, "code", map[string]any{"action": "resend"}), http.StatusTooManyRequests, "rate_limited")
	// A different address of the same network is not blocked: the network needs
	// 3 x max_failures.
	next := h.browser()
	next.ip = "203.0.113.77"
	res = next.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID = res.body["id"].(string)
	expectStatus(t, next.submit(flowID, "identifier", map[string]any{"identifier": "other@example.com", "method": "email_code"}), http.StatusOK, "")
	expectStatus(t, next.submit(flowID, "code", map[string]any{"code": h.lastCode()}), http.StatusOK, "")
	got, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, ident.ID)
	if err != nil || got.LockedUntil != nil {
		t.Fatalf("identity lock %+v %v", got, err)
	}
}

// TestForgedForwardedFor makes sure that a client that is not a trusted proxy cannot
// select its address with X-Forwarded-For: it cannot escape the block of its source,
// and it cannot make a block for a different address.
func TestForgedForwardedFor(t *testing.T) {
	h := newHarnessTrusting(t, nil)
	h.withDefaultRisk()
	h.createIdentity("known@example.com")
	attacker := h.browser()
	n := 0
	var last result
	for g := 0; g < 2; g++ {
		attacker.ip = ""
		res := attacker.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		flowID := res.body["id"].(string)
		expectStatus(t, attacker.submit(flowID, "identifier", map[string]any{"identifier": "known@example.com", "method": "email_code"}), http.StatusOK, "")
		for i := 0; i < maxCodeAttempts; i++ {
			// A different false address for each guess, and at the end the address of
			// the owner.
			n++
			attacker.ip = "198.51.100." + strconv.Itoa(n)
			if n == 10 {
				attacker.ip = "198.51.100.20"
			}
			last = attacker.submit(flowID, "code", map[string]any{"code": "000000"})
		}
	}
	// The 10th incorrect code from the peer address blocks it.
	expectStatus(t, last, http.StatusTooManyRequests, "rate_limited")
	ctx := context.Background()
	// The block is on the peer address, not on the addresses of the header.
	for ip, want := range map[string]string{"127.0.0.1": risk.Block, "198.51.100.20": risk.Allow, "198.51.100.3": risk.Allow} {
		d, err := h.eng.d.Risk.Evaluate(ctx, h.ten, risk.Input{Operation: risk.OpFlowSubmit, IP: ip, CodeSubmit: true})
		if err != nil || d.Action != want {
			t.Fatalf("%s: %+v %v, want %s", ip, d, err, want)
		}
	}
}

// TestCodeGuessingOwnerSignsIn makes sure that the owner of the address signs in with
// a correct code from a different source while an attacker sends incorrect codes for
// the address: a delay, not a 429 (record 0023).
func TestCodeGuessingOwnerSignsIn(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	h.createIdentity("known@example.com")
	attacker := h.browser()
	attacker.ip = "203.0.113.9"
	expectStatus(t, h.guessCodes(attacker, "known@example.com", 20).res, http.StatusTooManyRequests, "rate_limited")

	owner := h.browser()
	owner.ip = "198.51.100.20"
	res := owner.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, owner.submit(flowID, "identifier", map[string]any{"identifier": "known@example.com", "method": "email_code"}), http.StatusOK, "")
	res = owner.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["result"].(map[string]any)["type"] != "session" {
		t.Fatalf("owner: %s", res.raw)
	}
	// The code submit of the owner has a delay for the identifier. The rule
	// identifier_velocity also gives only a delay.
	ds := h.riskDecisions(owner.ip)
	if !hasDecision(ds, "delay", "code_guessing") || !hasDecision(ds, "delay", "identifier_velocity") {
		t.Fatalf("owner decisions %v", ds)
	}
	for _, d := range ds {
		if d["action"] != "delay" {
			t.Fatalf("owner decision %v", d)
		}
	}
}

// TestCodeCheckAfterBlockStarts makes sure that a code submit gets no code check if
// the block of its source starts after the risk engine evaluated the submit: here,
// during the delay of the submit.
func TestCodeCheckAfterBlockStarts(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	// The delay of the submit waits for the test, not for a timer. Thus the block
	// starts after the risk evaluation and before the code check on each run.
	waiting, release := make(chan struct{}, 1), make(chan struct{})
	h.eng.wait = func(ctx context.Context, _ time.Duration) bool {
		select {
		case waiting <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
			return false
		case <-release:
			return true
		}
	}
	// If the test stops before the end, the cleanup lets the submit continue. Then the
	// server can close.
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(free)
	ctx := context.Background()
	ident := h.createIdentity("known@example.com")
	b := h.browser()
	b.ip = "203.0.113.50"
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "known@example.com", "method": "email_code"}), http.StatusOK, "")
	correct := h.lastCode()
	failure := func(in risk.Input) {
		t.Helper()
		if err := h.s.Tx(ctx, func(q *store.Q) error {
			_, err := h.eng.d.Risk.CodeFailure(ctx, q, h.ten, in)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// 3 incorrect codes for the identifier from a different source: the next code
	// submit gets a delay.
	for i := 0; i < 3; i++ {
		failure(risk.Input{IP: "198.51.100.9", Identifier: "known@example.com", IdentityID: ident.ID})
	}
	done := make(chan result, 1)
	go func() { done <- b.submit(flowID, "code", map[string]any{"code": correct}) }()
	select {
	case <-waiting:
	case res := <-done:
		t.Fatalf("no delay before the code check: %d %s", res.status, res.raw)
	}
	// During the delay, the source gets a block after incorrect codes for a different
	// identifier.
	for i := 0; i < 10; i++ {
		failure(risk.Input{IP: "203.0.113.50", Identifier: "other@example.com"})
	}
	free()
	res = <-done
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
}

// ageCode moves the time of the last code of the flow back by d, thus the resend
// interval of the flow does not apply.
func (h *harness) ageCode(flowID string, d time.Duration) {
	h.t.Helper()
	ctx := context.Background()
	err := h.s.Tx(ctx, func(q *store.Q) error {
		f, err := q.GetFlowForUpdate(ctx, h.ten.ID, flowID)
		if err != nil {
			return err
		}
		fd, err := decodeData(f)
		if err != nil {
			return err
		}
		at := fd.CodeSentAt.Add(-d)
		fd.CodeSentAt = &at
		if f.Data, err = json.Marshal(fd); err != nil {
			return err
		}
		return q.UpdateFlow(ctx, f)
	})
	if err != nil {
		h.t.Fatal(err)
	}
}

// stepMessage returns the key and the context of the first step message.
func stepMessage(t *testing.T, res result) (string, map[string]any) {
	t.Helper()
	st, _ := res.body["step"].(map[string]any)
	msgs, _ := st["messages"].([]any)
	if len(msgs) == 0 {
		t.Fatalf("no step message: %s", res.raw)
	}
	m := msgs[0].(map[string]any)
	ctx, _ := m["context"].(map[string]any)
	return m["key"].(string), ctx
}

// TestCodeSendWait makes sure that the codes of one identifier have a wait after the
// free codes, for a known and an unknown identifier alike: the 4th code waits 2
// minutes, at the identifier step and at a resend, and OathID sends no email.
func TestCodeSendWait(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	h.createIdentity("known@example.com")
	var traces [2][]string
	for i, email := range []string{"known@example.com", "nobody@example.com"} {
		b := h.browser()
		b.ip = "198.51.10" + strconv.Itoa(i) + ".1"
		var flowID string
		for n := 1; n <= 3; n++ {
			res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
			flowID = res.body["id"].(string)
			expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "email_code"}), http.StatusOK, "")
		}
		emails := h.emailCount()
		b4 := h.browser()
		b4.ip = b.ip
		res := b4.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		res = b4.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": email, "method": "email_code"})
		expectStatus(t, res, http.StatusBadRequest, "")
		name, _ := stepOf(t, res)
		key, mctx := stepMessage(t, res)
		traces[i] = append(traces[i], fmt.Sprintf("%s %s %v", name, key, mctx["minutes"]))
		// A resend in the flow of the 3rd code, after the resend interval of the flow.
		h.ageCode(flowID, time.Minute)
		res = b.submit(flowID, "code", map[string]any{"action": "resend"})
		expectStatus(t, res, http.StatusBadRequest, "")
		key, mctx = stepMessage(t, res)
		traces[i] = append(traces[i], fmt.Sprintf("%s %v", key, mctx["minutes"]))
		if h.emailCount() != emails {
			t.Fatalf("%s: an email during the wait", email)
		}
	}
	want := []string{"identifier error.code_wait 2", "error.resend_limit 2"}
	if !slices.Equal(traces[0], want) || !slices.Equal(traces[1], want) {
		t.Fatalf("known %v, unknown %v", traces[0], traces[1])
	}
	// One risk decision with code_send_velocity for each identifier.
	evs, _, err := h.s.Q().ListAuditEvents(context.Background(), h.ten.ID, store.AuditFilter{Action: "risk.decision"}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range evs {
		if slices.Contains(ev.CauseCodes, risk.CauseCodeSendVelocity) {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("code_send_velocity decisions %d, want 2", n)
	}
}

func TestKnownIdentitySignIn(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	r := res.body["result"].(map[string]any)
	if res.body["state"] != "completed" || r["type"] != "session" || r["redirect_to"] != nil {
		t.Fatalf("result: %s", res.raw)
	}
}

func TestTooManyCodesFailsFlow(t *testing.T) {
	h := newHarness(t)
	// A policy with a high limit for code guesses: the flow limit applies first.
	pol, err := h.s.Q().GetRiskPolicy(context.Background(), h.ten.ID)
	if err != nil {
		t.Fatal(err)
	}
	pol.Policy.CodeGuessing.MaxFailures = 100
	if err := h.s.Q().PutRiskPolicy(context.Background(), pol, pol.Version); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "nobody@example.com", "method": "email_code"}), http.StatusOK, "")
	for i := 1; i <= 4; i++ {
		expectStatus(t, b.submit(flowID, "code", map[string]any{"code": "abc"}), http.StatusBadRequest, "")
	}
	res = b.submit(flowID, "code", map[string]any{"code": "abc"})
	expectStatus(t, res, http.StatusBadRequest, "")
	if res.body["state"] != "failed" || res.body["step"] != nil {
		t.Fatalf("flow: %s", res.raw)
	}
}

// TestCodeGuessesUnknownIdentifier makes sure that code guesses for an unknown email
// address get the same responses as for a known identity.
func TestCodeGuessesUnknownIdentifier(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	h.createIdentity("known@example.com")
	known := h.browser()
	known.ip = "198.51.100.1"
	unknown := h.browser()
	unknown.ip = "198.51.101.1"
	a := h.guessCodes(known, "known@example.com", 20).trace
	b := h.guessCodes(unknown, "nobody@example.com", 20).trace
	if !slices.Equal(a, b) || a[len(a)-1] != "code:429:<nil>" {
		t.Fatalf("known %v\nunknown %v", a, b)
	}
}

func TestVerificationUnknownSendsNoEmail(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	res := b.start(map[string]any{"type": "verification", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	_, nodes := stepOf(t, res)
	if nodeByName(nodes, "passkey", "passkey") != nil {
		t.Fatal("verification has a passkey node")
	}
	res = b.submit(flowID, "identifier", map[string]any{"identifier": "ghost@example.com", "method": "email_code"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != "code" {
		t.Fatalf("step %s", name)
	}
	if n := h.emailCount(); n != 0 {
		t.Fatalf("%d emails", n)
	}

	// A known identifier gets a code and the flow completes without a session.
	h.createIdentity("real@example.com")
	b2 := h.browser()
	res = b2.start(map[string]any{"type": "verification", "client_id": "cli_app", "return_to": "http://localhost:3002/done"})
	flowID = res.body["id"].(string)
	expectStatus(t, b2.submit(flowID, "identifier", map[string]any{"identifier": "real@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b2.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	r := res.body["result"].(map[string]any)
	if r["type"] != "redirect" || r["redirect_to"] != "http://localhost:3002/done" {
		t.Fatalf("result: %v", r)
	}
	if strings.Contains(res.header.Get("Set-Cookie"), "oathid_session=") {
		t.Fatal("verification set a session cookie")
	}
}

func TestStartErrors(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	expectStatus(t, b.start(map[string]any{"type": "sign_in", "client_id": "cli_nope"}), http.StatusBadRequest, "invalid_client")
	expectStatus(t, b.start(map[string]any{"type": "nope", "client_id": "cli_app"}), http.StatusBadRequest, "validation_failed")
	expectStatus(t, b.start(map[string]any{"type": "sign_in", "client_id": "cli_app", "return_to": "https://evil.example/x"}),
		http.StatusBadRequest, "invalid_return_to")
	expectStatus(t, b.start(map[string]any{"type": "sign_in", "client_id": "cli_app", "return_to": "http://localhost:3002/ok"}),
		http.StatusCreated, "")

	// Native mode.
	expectStatus(t, b.start(map[string]any{"type": "sign_in", "mode": "native", "client_id": "cli_app"}), http.StatusBadRequest, "pkce_required")
	expectStatus(t, b.start(map[string]any{"type": "sign_in", "mode": "native", "client_id": "cli_app",
		"code_challenge": strings.Repeat("a", 43), "code_challenge_method": "plain"}), http.StatusBadRequest, "pkce_required")
	expectStatus(t, b.start(map[string]any{"type": "sign_in", "mode": "native", "client_id": "cli_third",
		"code_challenge": strings.Repeat("a", 43)}), http.StatusForbidden, "first_party_required")

	// A disabled flow type.
	ctx := context.Background()
	def := &store.FlowDefinition{TenantID: h.ten.ID, Type: "registration", Definition: store.DefaultFlowDefinition("registration")}
	def.Definition.Enabled = false
	if err := h.s.Q().PutFlowDefinition(ctx, def, 0); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, b.start(map[string]any{"type": "registration", "client_id": "cli_app"}), http.StatusForbidden, "flow_disabled")
}

func TestNativeFlow(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("app@example.com")
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "mode": "native", "client_id": "cli_app",
		"code_challenge": strings.Repeat("b", 43), "state": "xyz", "scope": "openid email"})
	expectStatus(t, res, http.StatusCreated, "")
	if b.tok == "" || res.body["csrf_token"] != nil {
		t.Fatalf("native start: %s", res.raw)
	}
	if strings.Contains(res.header.Get("Set-Cookie"), "oathid_flow") {
		t.Fatal("native flow set a cookie")
	}
	flowID := res.body["id"].(string)
	tok := b.tok
	b.tok = ""
	expectStatus(t, b.do("GET", "/v1/flows/"+flowID, nil, nil), http.StatusForbidden, "forbidden")
	expectStatus(t, b.do("GET", "/v1/flows/"+flowID, nil, map[string]string{tokenHeader: "wrong"}), http.StatusForbidden, "forbidden")
	b.tok = tok
	got := b.do("GET", "/v1/flows/"+flowID, nil, b.headers())
	expectStatus(t, got, http.StatusOK, "")
	if _, found := got.body["flow_token"]; found {
		t.Fatal("GET returns the flow_token")
	}
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "app@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	r := res.body["result"].(map[string]any)
	if r["type"] != "authorization_code" || !strings.HasPrefix(r["code"].(string), "code_for_ses_") || r["state"] != "xyz" {
		t.Fatalf("result: %v", r)
	}
	if h.issuer.last.Scope != "openid email" || h.issuer.last.CodeChallenge != strings.Repeat("b", 43) {
		t.Fatalf("native auth: %+v", h.issuer.last)
	}
	if strings.Contains(res.header.Get("Set-Cookie"), "oathid_session") {
		t.Fatal("native flow set a session cookie")
	}
}

func TestCancelAndExpiry(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, b.do("DELETE", "/v1/flows/"+flowID, nil, nil), http.StatusForbidden, "csrf_invalid")
	expectStatus(t, b.do("DELETE", "/v1/flows/"+flowID, nil, b.headers()), http.StatusNoContent, "")
	got := b.do("GET", "/v1/flows/"+flowID, nil, nil)
	if got.body["state"] != "failed" || got.body["step"] != nil {
		t.Fatalf("cancelled flow: %s", got.raw)
	}
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "a@example.com"}), http.StatusConflict, "flow_not_active")

	// An expired flow.
	res = b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID = res.body["id"].(string)
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE flows SET expires_at = now() - interval '1 minute' WHERE id = $1`, flowID); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "a@example.com"}), http.StatusGone, "flow_expired")
	expectStatus(t, b.do("GET", "/v1/flows/"+flowID, nil, nil), http.StatusGone, "flow_expired")
	f, err := h.s.Q().GetFlow(context.Background(), h.ten.ID, flowID)
	if err != nil || f.State != "expired" {
		t.Fatalf("state %v %v", f, err)
	}
}

func TestStartAuthorizeFlow(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("oidc@example.com")
	c, err := h.s.Q().GetClient(context.Background(), h.ten.ID, "cli_app")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/oauth2/authorize?client_id=cli_app", nil)
	returnTo := "http://localhost:8000/oauth2/authorize?client_id=cli_app&state=s"
	flowID, err := h.eng.StartAuthorizeFlow(rec, req, h.ten, c, returnTo, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	var cookie *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "oathid_flow" {
			cookie = ck
		}
	}
	if cookie == nil {
		t.Fatal("no flow cookie")
	}
	u, _ := http.NewRequest("GET", h.srv.URL, nil)
	b.c.Jar.SetCookies(u.URL, []*http.Cookie{{Name: cookie.Name, Value: cookie.Value, Path: "/"}})
	got := b.do("GET", "/v1/flows/"+flowID, nil, nil)
	expectStatus(t, got, http.StatusOK, "")
	b.csrf = got.body["csrf_token"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "oidc@example.com", "method": "email_code"}), http.StatusOK, "")
	res := b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	r := res.body["result"].(map[string]any)
	if r["type"] != "redirect" || r["redirect_to"] != returnTo {
		t.Fatalf("result: %v", r)
	}
	if !strings.Contains(res.header.Get("Set-Cookie"), "oathid_session=") {
		t.Fatal("no session cookie")
	}
}

func TestBearerSession(t *testing.T) {
	h := newHarness(t)
	ident := h.createIdentity("bearer@example.com")
	ctx := context.Background()
	var s *store.Session
	err := h.s.Tx(ctx, func(q *store.Q) error {
		var err error
		s, _, err = session.New(h.s).Create(ctx, q, h.ten, session.CreateParams{IdentityID: ident.ID, AMR: []string{"otp"}, ACR: session.AAL1})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	signAlg := func(alg jose.SignatureAlgorithm, claims map[string]any) string {
		tok, err := h.km.Sign(ctx, h.ten.ID, alg, "at+jwt", claims)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	sign := func(claims map[string]any) string { return signAlg(keys.DefaultAlg, claims) }
	b := h.browser()
	exp := float64(4102444800)
	goodClaims := map[string]any{"iss": h.ten.Issuer, "aud": h.ten.Issuer, "client_id": "cli_app", "exp": exp, "sid": s.ID, "sub": ident.ID}
	// The bearer check accepts a token of each algorithm of the tenant keys.
	for _, alg := range keys.Algorithms {
		res := b.do("GET", "/v1/session", nil, map[string]string{"Authorization": "Bearer " + signAlg(alg, goodClaims)})
		expectStatus(t, res, http.StatusOK, "")
		if res.body["id"] != s.ID {
			t.Fatalf("session (%s): %s", alg, res.raw)
		}
	}
	good := sign(goodClaims)
	// The token of a client that is not first-party, or a token without the issuer as
	// audience, does not give the session.
	for _, claims := range []map[string]any{
		{"iss": h.ten.Issuer, "aud": h.ten.Issuer, "client_id": "cli_third", "exp": exp, "sid": s.ID},
		{"iss": h.ten.Issuer, "aud": "https://api.example.com", "client_id": "cli_app", "exp": exp, "sid": s.ID},
	} {
		res := b.do("GET", "/v1/session", nil, map[string]string{"Authorization": "Bearer " + sign(claims)})
		expectStatus(t, res, http.StatusUnauthorized, "unauthenticated")
	}
	wrongIss := sign(map[string]any{"iss": "http://other", "exp": exp, "sid": s.ID})
	expectStatus(t, b.do("GET", "/v1/session", nil, map[string]string{"Authorization": "Bearer " + wrongIss}), http.StatusUnauthorized, "unauthenticated")
	expired := sign(map[string]any{"iss": h.ten.Issuer, "exp": 1000, "sid": s.ID})
	expectStatus(t, b.do("GET", "/v1/session", nil, map[string]string{"Authorization": "Bearer " + expired}), http.StatusUnauthorized, "unauthenticated")
	idTok, _ := h.km.Sign(ctx, h.ten.ID, keys.DefaultAlg, "JWT", map[string]any{"iss": h.ten.Issuer, "exp": exp, "sid": s.ID})
	expectStatus(t, b.do("GET", "/v1/session", nil, map[string]string{"Authorization": "Bearer " + idTok}), http.StatusUnauthorized, "unauthenticated")
	expectStatus(t, b.do("DELETE", "/v1/session", nil, map[string]string{"Authorization": "Bearer " + good}), http.StatusNoContent, "")
	expectStatus(t, b.do("GET", "/v1/session", nil, map[string]string{"Authorization": "Bearer " + good}), http.StatusUnauthorized, "unauthenticated")
}

func TestTheme(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	res := b.do("GET", "/v1/theme?client_id=cli_app", nil, nil)
	expectStatus(t, res, http.StatusOK, "")
	if res.body["id"] != "default" || res.header.Get("ETag") != `"default-v1"` || res.header.Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("theme: %s %v", res.raw, res.header)
	}
	if res.body["tokens"].(map[string]any)["color-primary"] != "#0b5fff" || res.body["logo_url"] != nil {
		t.Fatalf("theme: %s", res.raw)
	}
	expectStatus(t, b.do("GET", "/v1/theme?client_id=cli_app", nil, map[string]string{"If-None-Match": `"default-v1"`}), http.StatusNotModified, "")
	expectStatus(t, b.do("GET", "/v1/theme?client_id=cli_nope", nil, nil), http.StatusNotFound, "not_found")

	ctx := context.Background()
	cid := "cli_app"
	th := &store.Theme{TenantID: h.ten.ID, ID: "thm_brand", Name: "Brand", ClientID: &cid,
		Document: json.RawMessage(`{"tokens":{"color-primary":"#ff0000"},"logo_url":"https://cdn.example/logo.svg"}`)}
	if err := h.s.Q().CreateTheme(ctx, th); err != nil {
		t.Fatal(err)
	}
	res = b.do("GET", "/v1/theme?client_id=cli_app", nil, map[string]string{"If-None-Match": `"default-v1"`})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["id"] != "thm_brand" || res.body["name"] != "Brand" || res.header.Get("ETag") != `"thm_brand-v1"` ||
		res.body["tokens"].(map[string]any)["color-primary"] != "#ff0000" || res.body["logo_url"] != "https://cdn.example/logo.svg" {
		t.Fatalf("theme: %s %v", res.raw, res.header)
	}
	// The other client gets the built-in theme: the stored theme is for cli_app only.
	res = b.do("GET", "/v1/theme?client_id=cli_third", nil, nil)
	if res.body["id"] != "default" {
		t.Fatalf("theme: %s", res.raw)
	}
}

func TestWebAuthnConfigDefaults(t *testing.T) {
	c := webAuthnConfig(&store.Tenant{Name: "Acme", Issuer: "https://id.example.com/t/acme", UIURL: "https://login.example.com/x"}, nil)
	if c.RPID != "id.example.com" || c.RPDisplayName != "Acme" || len(c.RPOrigins) != 2 ||
		c.RPOrigins[0] != "https://id.example.com" || c.RPOrigins[1] != "https://login.example.com" {
		t.Fatalf("config: %+v", c)
	}
	c = webAuthnConfig(&store.Tenant{Issuer: "http://localhost:8000", UIURL: "http://localhost:8000",
		Settings: store.TenantSettings{WebAuthn: store.WebAuthnConf{RPID: "example.org", RPName: "Ex", Origins: []string{"https://a.example.org"}}}}, nil)
	if c.RPID != "example.org" || c.RPDisplayName != "Ex" || len(c.RPOrigins) != 1 {
		t.Fatalf("config: %+v", c)
	}
}

func TestReturnToAllowed(t *testing.T) {
	c := &store.Client{AllowedOrigins: []string{"https://app.example.com/"}, RedirectURIs: []string{"https://cb.example.com/callback", "com.example.app:/cb"}}
	for raw, want := range map[string]bool{
		"https://app.example.com/home":       true,
		"https://cb.example.com/other":       true,
		"https://evil.example.com/":          false,
		"javascript:alert(1)":                false,
		"//app.example.com/x":                false,
		"https://user@app.example.com/x":     false,
		"https://app.example.com.evil.com/x": false,
	} {
		if got := returnToAllowed(c, raw); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
}

func TestRiskBlock(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pol, err := h.s.Q().GetRiskPolicy(ctx, h.ten.ID)
	if err != nil {
		t.Fatal(err)
	}
	pol.Policy.IPVelocity = store.VelocityRule{WindowSeconds: 300, DelayThreshold: 0, BlockThreshold: 2}
	if err := h.s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "bad", "method": "email_code"}), http.StatusBadRequest, "")
	res = b.submit(flowID, "identifier", map[string]any{"identifier": "x@example.com", "method": "email_code"})
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
	if res.header.Get("Retry-After") != "60" {
		t.Fatalf("Retry-After %q", res.header.Get("Retry-After"))
	}
	if strings.Contains(string(res.raw), "ip_velocity") {
		t.Fatal("the problem shows the cause code")
	}
	evs, _, err := h.s.Q().ListAuditEvents(ctx, h.ten.ID, store.AuditFilter{Action: "risk.decision"}, store.Page{Limit: 10})
	if err != nil || len(evs) == 0 {
		t.Fatalf("audit: %v %v", evs, err)
	}
}

func TestBeforeRegistrationDeny(t *testing.T) {
	h := newHarness(t)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"action":"deny","message":{"key":"error.domain_not_allowed","text":"Use your work email address."}}`))
	}))
	defer hook.Close()
	h.ten.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: hook.URL, TimeoutMS: 2000}
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "deny@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusBadRequest, "")
	msgs := res.body["step"].(map[string]any)["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["key"] != "error.domain_not_allowed" {
		t.Fatalf("deny: %s", res.raw)
	}
	if _, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "deny@example.com"); err == nil {
		t.Fatal("the identity exists")
	}

	// A hook that fails (fail_closed by default).
	h.ten.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: "http://127.0.0.1:1/none", TimeoutMS: 500}
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusBadRequest, "")
	msgs = res.body["step"].(map[string]any)["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["key"] != "error.registration_failed" {
		t.Fatalf("failure: %s", res.raw)
	}
}

// A before_registration hook can add identifier traits. The person proved only the
// email address of the flow with the code. Thus only that identifier is verified,
// and each identifier that the hook adds stays unverified.
func TestBeforeRegistrationAddedIdentifierUnverified(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.s.Q().CreateSchema(ctx, &store.IdentitySchema{TenantID: h.ten.ID, ID: "sch_more", Name: "More", Schema: json.RawMessage(`{
		"type": "object",
		"properties": {
			"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
			"backup_email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
			"phone": {"type": "string", "x-oathid": {"identifier": "phone", "verifiable": true}},
			"name": {"type": "string"}
		},
		"required": ["email"],
		"additionalProperties": false
	}`)}); err != nil {
		t.Fatal(err)
	}
	def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typeSignIn)
	if err != nil {
		t.Fatal(err)
	}
	def.Definition.SchemaID = "sch_more"
	if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}
	var reply atomic.Value
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(reply.Load().(string)))
	}))
	defer hook.Close()
	h.ten.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: hook.URL, TimeoutMS: 2000}

	// The refusal: the hook cannot change the email address that the person proved.
	reply.Store(`{"action":"allow","traits":{"email":"victim@example.com"}}`)
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "mallory@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusBadRequest, "")
	for _, v := range []string{"mallory@example.com", "victim@example.com"} {
		if _, err := h.s.Q().FindIdentifier(ctx, h.ten.ID, "email", v); err == nil {
			t.Fatalf("the hook changed the email address: an identity has %s", v)
		}
	}

	// The attack: the hook adds a second email address and a phone number. The check
	// below applies to each identifier type.
	reply.Store(`{"action":"allow","traits":{"email":"Mallory@Example.com","backup_email":"Victim@Example.com","phone":"+442079460002"}}`)
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	proved, err := h.s.Q().FindIdentifier(ctx, h.ten.ID, "email", "mallory@example.com")
	if err != nil {
		t.Fatal(err)
	}
	ident, err := h.s.Q().GetIdentity(ctx, h.ten.ID, proved.IdentityID)
	if err != nil {
		t.Fatal(err)
	}
	added := false
	for _, idf := range ident.Identifiers {
		want := idf.Type == "email" && idf.Value == "mallory@example.com"
		if idf.Verified != want || (idf.VerifiedAt != nil) != want {
			t.Errorf("identifier %s %s: verified %v at %v, want verified %v", idf.Type, idf.Value, idf.Verified, idf.VerifiedAt, want)
		}
		added = added || (idf.Type == "email" && idf.Value == "victim@example.com")
	}
	if len(ident.Identifiers) < 2 || !added {
		t.Fatalf("the identifier from the hook is missing: %+v", ident.Identifiers)
	}
	if !proved.Verified {
		t.Fatal("the email address that the person proved is not verified")
	}
}

// loopbackPolicy is the outbound rule of the tests: the test servers listen on the
// loopback addresses.
var loopbackPolicy = outbound.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")})
