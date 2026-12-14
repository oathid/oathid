package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

const devKey = "oak_e2e_test_key"

type e2e struct {
	t      *testing.T
	s      *store.Store
	pub    *httptest.Server
	adm    *httptest.Server
	client *http.Client
	tn     *store.Tenant
	km     *keys.Manager
	app    *App
	// code returns the code of the last email. The default reads the outbox.
	code func() string
}

func newE2E(t *testing.T) *e2e {
	t.Helper()
	return newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true})
}

// newE2EConfig starts the two listeners with the configuration cfg.
func newE2EConfig(t *testing.T, cfg config.Config) *e2e {
	t.Helper()
	s := storetest.New(t)
	ctx := context.Background()
	km := keys.NewManager(s, storetest.MasterKey(t))
	if err := tenant.SeedDev(ctx, s, km, devKey); err != nil {
		t.Fatal(err)
	}
	app, err := New(cfg, s, km)
	if err != nil {
		t.Fatal(err)
	}
	pub := httptest.NewServer(app.PublicHandler())
	adm := httptest.NewServer(app.AdminHandler())
	t.Cleanup(func() { pub.Close(); adm.Close() })
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	tn, err := s.Q().GetTenantBySlug(ctx, tenant.DevSlug)
	if err != nil {
		t.Fatal(err)
	}
	e := &e2e{t: t, s: s, pub: pub, adm: adm, client: c, tn: tn, km: km, app: app}
	e.code = e.latestCode
	return e
}

// local changes a URL of the dev issuer into a URL of the test server.
func (e *e2e) local(u string) string {
	return strings.Replace(u, tenant.DevIssuer, e.pub.URL, 1)
}

func (e *e2e) do(method, u string, body io.Reader, hdr map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		e.t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func (e *e2e) jsonDo(method, u string, in any, hdr map[string]string, out any) int {
	e.t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = strings.NewReader(string(b))
		if hdr == nil {
			hdr = map[string]string{}
		}
		hdr["Content-Type"] = "application/json"
	}
	resp, b := e.do(method, u, body, hdr)
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			e.t.Fatalf("%s %s: status %d, body is not JSON: %s", method, u, resp.StatusCode, b)
		}
	}
	return resp.StatusCode
}

type flowResp struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	CSRFToken string `json:"csrf_token"`
	Step      *struct {
		Name  string `json:"name"`
		Nodes []struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"nodes"`
	} `json:"step"`
	Result *struct {
		Type       string `json:"type"`
		RedirectTo string `json:"redirect_to"`
	} `json:"result"`
	Code string `json:"code"`
}

func (e *e2e) latestCode() string {
	e.t.Helper()
	entries, err := e.s.Q().ListOutbox(context.Background(), e.tn.ID, store.OutboxEmail, 1)
	if err != nil || len(entries) == 0 {
		e.t.Fatalf("no email in the outbox: %v", err)
	}
	var m struct {
		Code string `json:"code"`
		Text string `json:"text"`
	}
	_ = json.Unmarshal(entries[0].Payload, &m)
	if len(m.Code) != 6 || !strings.Contains(m.Text, m.Code) {
		e.t.Fatalf("email %+v", m)
	}
	return m.Code
}

func pkce() (verifier, challenge string) {
	verifier = "e2e-verifier-0123456789-0123456789-0123456789-abcdef"
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// signIn runs the authorization code flow with an email code and returns the
// token response.
func (e *e2e) signIn(email string) map[string]any {
	e.t.Helper()
	return e.signInWith(email, "email_code")
}

// signInWith runs the authorization code flow with the identifier and the code
// method (email_code or sms_code), and returns the token response. e.code gives the
// code.
func (e *e2e) signInWith(identifier, method string) map[string]any {
	e.t.Helper()
	verifier, challenge := pkce()
	q := url.Values{
		"client_id": {tenant.DevClientID}, "redirect_uri": {tenant.DevSampleRedirct}, "response_type": {"code"},
		"scope": {"openid email profile offline_access"}, "state": {"st-1"}, "nonce": {"n-1"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	resp, body := e.do("GET", e.pub.URL+"/oauth2/authorize?"+q.Encode(), nil, nil)
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("authorize: status %d: %s", resp.StatusCode, body)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, tenant.DevUIURL+"/sign-in?flow=flw_") {
		e.t.Fatalf("authorize: location %s", loc)
	}
	flowID := strings.TrimPrefix(loc, tenant.DevUIURL+"/sign-in?flow=")

	var f flowResp
	if st := e.jsonDo("GET", e.pub.URL+"/v1/flows/"+flowID, nil, nil, &f); st != 200 || f.Step == nil || f.Step.Name != "identifier" {
		e.t.Fatalf("get flow: status %d flow %+v", st, f)
	}
	csrf := map[string]string{"X-OathID-CSRF": f.CSRFToken}
	submit := func(step string, values map[string]any) (int, flowResp) {
		var out flowResp
		st := e.jsonDo("POST", e.pub.URL+"/v1/flows/"+flowID+"/submit", map[string]any{"step": step, "values": values}, map[string]string{"X-OathID-CSRF": csrf["X-OathID-CSRF"]}, &out)
		return st, out
	}
	st, f := submit("identifier", map[string]any{"identifier": identifier, "method": method})
	if st != 200 || f.Step == nil || f.Step.Name != "code" {
		e.t.Fatalf("identifier: status %d flow %+v", st, f)
	}
	st, f = submit("code", map[string]any{"code": e.code()})
	if st != 200 {
		e.t.Fatalf("code: status %d flow %+v", st, f)
	}
	if f.Step != nil && f.Step.Name == "passkey_enroll" {
		st, f = submit("passkey_enroll", map[string]any{"action": "skip"})
		if st != 200 {
			e.t.Fatalf("skip: status %d", st)
		}
	}
	if f.State != "completed" || f.Result == nil || f.Result.Type != "redirect" {
		e.t.Fatalf("flow did not complete: %+v", f)
	}
	resp, body = e.do("GET", e.local(f.Result.RedirectTo), nil, nil)
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("authorize with session: status %d: %s", resp.StatusCode, body)
	}
	cb, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(cb.String(), tenant.DevSampleRedirct) || cb.Query().Get("state") != "st-1" || cb.Query().Get("code") == "" {
		e.t.Fatalf("callback %s", resp.Header.Get("Location"))
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {cb.Query().Get("code")}, "redirect_uri": {tenant.DevSampleRedirct},
		"client_id": {tenant.DevClientID}, "code_verifier": {verifier},
	}
	var tok map[string]any
	resp, body = e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader(form.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if resp.StatusCode != 200 {
		e.t.Fatalf("token: status %d: %s", resp.StatusCode, body)
	}
	_ = json.Unmarshal(body, &tok)
	return tok
}

func jwtPart(t *testing.T, token string, part int) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %s", token)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[part])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func (e *e2e) refresh(rt string) (int, map[string]any) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {tenant.DevClientID}}
	resp, body := e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader(form.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	return resp.StatusCode, m
}

// TestEndToEnd runs the main paths of release 0.1 through the public and the admin
// listeners: sign-in with an email code through the authorize endpoint, tokens,
// userinfo, refresh rotation, refresh reuse, code guesses and the Admin API.
func TestEndToEnd(t *testing.T) {
	e := newE2E(t)

	// Discovery and JWKS.
	var disc map[string]any
	if st := e.jsonDo("GET", e.pub.URL+"/.well-known/openid-configuration", nil, nil, &disc); st != 200 || disc["issuer"] != tenant.DevIssuer {
		t.Fatalf("discovery: %d %v", st, disc)
	}
	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	if st := e.jsonDo("GET", e.pub.URL+"/oauth2/jwks", nil, nil, &jwks); st != 200 || len(jwks.Keys) < 2 {
		t.Fatalf("jwks: %d %v", st, jwks)
	}

	// CORS preflight from the sample app.
	resp, _ := e.do("OPTIONS", e.pub.URL+"/oauth2/token", nil, map[string]string{
		"Origin": tenant.DevSampleOrigin, "Access-Control-Request-Method": "POST"})
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != tenant.DevSampleOrigin {
		t.Fatalf("preflight: status %d headers %v", resp.StatusCode, resp.Header)
	}

	tok := e.signIn("ada@example.com")
	at, _ := tok["access_token"].(string)
	rt, _ := tok["refresh_token"].(string)
	idt, _ := tok["id_token"].(string)
	if at == "" || rt == "" || idt == "" {
		t.Fatalf("token response %v", tok)
	}
	if h := jwtPart(t, at, 0); h["typ"] != "at+jwt" || h["alg"] != "RS256" {
		t.Fatalf("access token header %v", h)
	}
	claims := jwtPart(t, at, 1)
	for _, c := range []string{"iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope", "auth_time", "acr", "amr", "sid"} {
		if _, ok := claims[c]; !ok {
			t.Errorf("access token has no claim %s: %v", c, claims)
		}
	}
	if idc := jwtPart(t, idt, 1); idc["nonce"] != "n-1" || idc["email"] != "ada@example.com" {
		t.Errorf("ID token claims %v", idc)
	}

	// Userinfo and the session of the token.
	var ui map[string]any
	if st := e.jsonDo("GET", e.pub.URL+"/oauth2/userinfo", nil, map[string]string{"Authorization": "Bearer " + at}, &ui); st != 200 || ui["email"] != "ada@example.com" {
		t.Fatalf("userinfo: %d %v", st, ui)
	}
	var sess map[string]any
	if st := e.jsonDo("GET", e.pub.URL+"/v1/session", nil, map[string]string{"Authorization": "Bearer " + at}, &sess); st != 200 {
		t.Fatalf("session: %d %v", st, sess)
	}

	// Refresh rotation, then reuse of the first refresh token.
	st, tok2 := e.refresh(rt)
	if st != 200 || tok2["refresh_token"] == nil || tok2["refresh_token"] == rt {
		t.Fatalf("refresh: %d %v", st, tok2)
	}
	if st, body := e.refresh(rt); st != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("reuse: %d %v", st, body)
	}
	if st, body := e.refresh(tok2["refresh_token"].(string)); st != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("rotated token after reuse: %d %v", st, body)
	}

	// Admin API with the dev key.
	adm := map[string]string{"Authorization": "Bearer " + devKey}
	var tenants struct {
		Data []struct {
			ID   string `json:"id"`
			Slug string `json:"slug"`
		} `json:"data"`
		NextCursor *string `json:"next_cursor"`
	}
	if st := e.jsonDo("GET", e.adm.URL+"/admin/v1/tenants", nil, adm, &tenants); st != 200 || len(tenants.Data) != 1 || tenants.Data[0].Slug != "dev" {
		t.Fatalf("tenants: %d %+v", st, tenants)
	}
	auditURL := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/audit-events?action=risk.decision"
	var audits struct {
		Data []struct {
			CauseCodes []string       `json:"cause_codes"`
			Details    map[string]any `json:"details"`
		} `json:"data"`
	}
	if st := e.jsonDo("GET", auditURL, nil, adm, &audits); st != 200 || len(audits.Data) == 0 || audits.Data[0].CauseCodes[0] != "refresh_token_reuse" {
		t.Fatalf("audit events: %d %+v", st, audits)
	}

	// Code guesses for a known identity: the code stops after the fifth incorrect try,
	// and the flow gets the state failed. The risk engine delays the last code submits, but it does
	// not lock the identity (record 0023).
	var f flowResp
	if st := e.jsonDo("POST", e.pub.URL+"/v1/flows", map[string]any{"type": "sign_in", "client_id": tenant.DevClientID}, nil, &f); st != 201 {
		t.Fatalf("start flow: %d %+v", st, f)
	}
	// This part sends the header in the earlier spelling X-OathId-CSRF on purpose:
	// HTTP header names are case-insensitive, and the server must accept it.
	csrf := map[string]string{"X-OathId-CSRF": f.CSRFToken}
	submitURL := e.pub.URL + "/v1/flows/" + f.ID + "/submit"
	if st := e.jsonDo("POST", submitURL, map[string]any{"step": "identifier", "values": map[string]any{"identifier": "ada@example.com", "method": "email_code"}}, csrf, &f); st != 200 {
		t.Fatalf("identifier: %d", st)
	}
	last := 0
	for i := 0; i < 5; i++ {
		last = e.jsonDo("POST", submitURL, map[string]any{"step": "code", "values": map[string]any{"code": "000000"}}, map[string]string{"X-OathId-CSRF": csrf["X-OathId-CSRF"]}, &f)
	}
	if last != http.StatusBadRequest || f.State != "failed" {
		t.Fatalf("the fifth incorrect code: status %d, state %q, want 400 and failed", last, f.State)
	}
	if st := e.jsonDo("GET", auditURL, nil, adm, &audits); st != 200 || len(audits.Data) == 0 ||
		audits.Data[0].Details["action"] != "delay" || !slices.Contains(audits.Data[0].CauseCodes, "code_guessing") {
		t.Fatalf("audit events after the code guesses: %d %+v", st, audits)
	}
	var idents struct {
		Data []struct {
			ID   string          `json:"id"`
			Lock json.RawMessage `json:"lock"`
		} `json:"data"`
	}
	identsURL := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/identities?identifier=ADA@example.com"
	if st := e.jsonDo("GET", identsURL, nil, adm, &idents); st != 200 || len(idents.Data) != 1 || string(idents.Data[0].Lock) != "null" {
		t.Fatalf("identity lock: %d %+v", st, idents)
	}
	var unlocked struct {
		Lock json.RawMessage `json:"lock"`
	}
	unlockURL := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/identities/" + idents.Data[0].ID + "/unlock"
	if st := e.jsonDo("POST", unlockURL, nil, adm, &unlocked); st != 200 || string(unlocked.Lock) != "null" {
		t.Fatalf("unlock: %d %s", st, unlocked.Lock)
	}
}
