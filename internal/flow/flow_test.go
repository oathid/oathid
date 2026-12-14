package flow

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/go-jose/go-jose/v4"

	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/keys"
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

func newHarness(t *testing.T) *harness {
	t.Helper()
	s := storetest.New(t)
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	ctx := context.Background()
	ten := &store.Tenant{Slug: "acme", Name: "Acme", Issuer: "http://localhost:8000", UIURL: "http://localhost:8000"}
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
		Store: s, Tenants: tenant.NewResolver(s, ""), Sessions: session.New(s), Keys: km, Risk: risk.New(s), Hooks: hooks.New(mk),
	})
	iss := &fakeIssuer{}
	eng.SetCodeIssuer(iss)
	r := chi.NewRouter()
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

	// Sign out.
	expectStatus(t, b.do("DELETE", "/v1/session", nil, nil), http.StatusNoContent, "")
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
}

func (h *harness) createIdentity(email string) *store.Identity {
	h.t.Helper()
	ctx := context.Background()
	var ident *store.Identity
	err := h.s.Tx(ctx, func(q *store.Q) error {
		var err error
		ident, err = identity.Create(ctx, q, h.ten.ID, identity.CreateParams{Traits: json.RawMessage(`{"email":"` + email + `"}`), Verified: true})
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return ident
}

func TestCodeGuessingLocksIdentity(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("known@example.com")
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "known@example.com", "method": "email_code"}), http.StatusOK, "")
	code := h.lastCode()
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for i := 1; i <= 4; i++ {
		expectStatus(t, b.submit(flowID, "code", map[string]any{"code": wrong}), http.StatusBadRequest, "")
	}
	res = b.submit(flowID, "code", map[string]any{"code": wrong})
	expectStatus(t, res, http.StatusTooManyRequests, "email_code_locked")
	if res.header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	// The correct code does not help now.
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": code}), http.StatusTooManyRequests, "email_code_locked")
	// A new flow for the locked identity.
	b2 := h.browser()
	res = b2.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, b2.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": "known@example.com", "method": "email_code"}),
		http.StatusTooManyRequests, "email_code_locked")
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
// address get the same responses as for a known identity: the fifth incorrect code
// gives 429, and a new flow for the address gives 429 at the identifier step.
func TestCodeGuessesUnknownIdentifier(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "nobody@example.com", "method": "email_code"}), http.StatusOK, "")
	for i := 1; i <= 4; i++ {
		expectStatus(t, b.submit(flowID, "code", map[string]any{"code": "000000"}), http.StatusBadRequest, "")
	}
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": "000000"}), http.StatusTooManyRequests, "email_code_locked")
	res = b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID = res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "NOBODY@example.com", "method": "email_code"}), http.StatusTooManyRequests, "email_code_locked")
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
	c := webAuthnConfig(&store.Tenant{Name: "Acme", Issuer: "https://id.example.com/t/acme", UIURL: "https://login.example.com/x"})
	if c.RPID != "id.example.com" || c.RPDisplayName != "Acme" || len(c.RPOrigins) != 2 ||
		c.RPOrigins[0] != "https://id.example.com" || c.RPOrigins[1] != "https://login.example.com" {
		t.Fatalf("config: %+v", c)
	}
	c = webAuthnConfig(&store.Tenant{Issuer: "http://localhost:8000", UIURL: "http://localhost:8000",
		Settings: store.TenantSettings{WebAuthn: store.WebAuthnConf{RPID: "example.org", RPName: "Ex", Origins: []string{"https://a.example.org"}}}})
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
