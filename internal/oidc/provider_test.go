package oidc_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-jose/go-jose/v4"

	"github.com/oathid/oathid/internal/flow"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/oidc"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

const (
	spaClient     = "cli_spa"
	spaRedirect   = "https://app.example/callback"
	spaPostLogout = "https://app.example/"
	svcClient     = "cli_svc"
	svcSecret     = "svc-secret-value"
	jwtClient     = "cli_jwt"
	uiURL         = "https://ui.example"
)

type fakeFlows struct {
	returnTo string
	client   string
}

func (f *fakeFlows) StartAuthorizeFlow(w http.ResponseWriter, r *http.Request, t *store.Tenant, c *store.Client, returnTo string) (string, error) {
	f.returnTo, f.client = returnTo, c.ID
	return "flw_test", nil
}

type env struct {
	t        *testing.T
	ctx      context.Context
	s        *store.Store
	km       *keys.Manager
	sessions *session.Manager
	p        *oidc.Provider
	flows    *fakeFlows
	srv      *httptest.Server
	ten      *store.Tenant
	http     *http.Client
	jwtKey   *rsa.PrivateKey
}

func newEnv(t *testing.T) *env {
	t.Helper()
	s := storetest.New(t)
	ctx := context.Background()
	e := &env{t: t, ctx: ctx, s: s, flows: &fakeFlows{}}
	e.km = keys.NewManager(s, storetest.MasterKey(t))
	e.sessions = session.New(s)
	res := tenant.NewResolver(s, "")
	p, err := oidc.New(oidc.Deps{
		Store: s, Tenants: res, Sessions: e.sessions, Keys: e.km, Risk: risk.New(s),
		Hooks: hooks.New(e.km.MasterKey()), Flows: e.flows,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.p = p
	r := chi.NewRouter()
	r.Use(res.Middleware, res.CORS)
	p.Routes(r)
	e.srv = httptest.NewServer(r)
	t.Cleanup(e.srv.Close)
	host := strings.TrimPrefix(e.srv.URL, "http://")
	e.ten = &store.Tenant{Slug: "acme", Name: "Acme", Domain: &host, Issuer: e.srv.URL, UIURL: uiURL}
	e.jwtKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &e.jwtKey.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
	}})
	secretHash := id.HashString(svcSecret)
	err = s.Tx(ctx, func(q *store.Q) error {
		if err := tenant.Create(ctx, q, e.km, e.ten); err != nil {
			return err
		}
		for _, c := range []*store.Client{
			{ID: spaClient, Name: "SPA", FirstParty: true, RedirectURIs: []string{spaRedirect},
				PostLogoutRedirectURIs:  []string{spaPostLogout},
				GrantTypes:              []string{"authorization_code", "refresh_token"},
				Scopes:                  []string{"openid", "profile", "email", "offline_access"},
				TokenEndpointAuthMethod: "none", IDTokenAlg: "RS256"},
			{ID: svcClient, Name: "Service", GrantTypes: []string{"client_credentials"},
				Scopes: []string{"orders:read", "orders:write"}, TokenEndpointAuthMethod: "client_secret_basic",
				SecretHash: &secretHash, IDTokenAlg: "RS256"},
			{ID: jwtClient, Name: "JWT client", GrantTypes: []string{"client_credentials"},
				Scopes: []string{"orders:read"}, TokenEndpointAuthMethod: "private_key_jwt", JWKS: jwks,
				IDTokenAlg: "RS256"},
		} {
			c.TenantID = e.ten.ID
			if err := q.CreateClient(ctx, c); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	e.http = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return e
}

// signIn makes an identity and a session, and returns them with the cookie token.
func (e *env) signIn(email, name string) (*store.Identity, *store.Session, string) {
	e.t.Helper()
	var ident *store.Identity
	var sess *store.Session
	var token string
	err := e.s.Tx(e.ctx, func(q *store.Q) error {
		traits, _ := json.Marshal(map[string]string{"email": email, "name": name})
		var err error
		ident, err = identity.Create(e.ctx, q, e.ten.ID, identity.CreateParams{Traits: traits, Verified: true})
		if err != nil {
			return err
		}
		sess, token, err = e.sessions.Create(e.ctx, q, e.ten, session.CreateParams{
			IdentityID: ident.ID, AMR: []string{"email_code"}, ACR: session.AAL1, ClientID: spaClient,
		})
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return ident, sess, token
}

func pkce() (verifier, challenge string) {
	verifier = id.Secret(32)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func (e *env) get(path string, cookie string, header http.Header) *http.Response {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: session.CookieBase, Value: cookie})
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := e.http.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp
}

func (e *env) post(path string, form url.Values, user, pass string) (int, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(url.QueryEscape(user), url.QueryEscape(pass))
	}
	resp, err := e.http.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK && resp.Header.Get("Cache-Control") != "no-store" {
		e.t.Errorf("%s: Cache-Control = %q", path, resp.Header.Get("Cache-Control"))
	}
	body, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return resp.StatusCode, out
}

func readJSON(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

// authorize sends an authorize request with the session cookie and returns the
// code of the redirect.
func (e *env) authorize(cookie, scope, challenge string) string {
	e.t.Helper()
	q := url.Values{
		"response_type": {"code"}, "client_id": {spaClient}, "redirect_uri": {spaRedirect}, "scope": {scope},
		"state": {"st1"}, "nonce": {"n1"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	resp := e.get("/oauth2/authorize?"+q.Encode(), cookie, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("authorize status = %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		e.t.Fatal(err)
	}
	if !strings.HasPrefix(loc.String(), spaRedirect+"?") {
		e.t.Fatalf("authorize location = %s", loc)
	}
	if loc.Query().Get("state") != "st1" || loc.Query().Get("iss") != e.ten.Issuer {
		e.t.Fatalf("authorize location = %s", loc)
	}
	code := loc.Query().Get("code")
	if code == "" {
		e.t.Fatalf("no code: %s", loc)
	}
	return code
}

// claims verifies a JWT with the published keys and returns its claims and its
// typ header.
func (e *env) claims(token string) (map[string]any, string) {
	e.t.Helper()
	jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		e.t.Fatal(err)
	}
	set, err := e.km.JWKS(e.ctx, e.ten.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	keys := set.Key(jws.Signatures[0].Header.KeyID)
	if len(keys) != 1 {
		e.t.Fatalf("no key %q", jws.Signatures[0].Header.KeyID)
	}
	payload, err := jws.Verify(keys[0].Key)
	if err != nil {
		e.t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(payload, &out); err != nil {
		e.t.Fatal(err)
	}
	typ, _ := jws.Signatures[0].Header.ExtraHeaders[jose.HeaderType].(string)
	return out, typ
}

func TestDiscoveryAndJWKS(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		resp := e.get(path, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d", path, resp.StatusCode)
		}
		d := readJSON(t, resp)
		if d["issuer"] != e.ten.Issuer || d["token_endpoint"] != e.ten.Issuer+"/oauth2/token" ||
			d["jwks_uri"] != e.ten.Issuer+"/oauth2/jwks" || d["end_session_endpoint"] != e.ten.Issuer+"/oauth2/end_session" {
			t.Fatalf("%s = %v", path, d)
		}
		if got, _ := json.Marshal(d["code_challenge_methods_supported"]); string(got) != `["S256"]` {
			t.Errorf("code_challenge_methods_supported = %s", got)
		}
		if got, _ := json.Marshal(d["response_types_supported"]); string(got) != `["code"]` {
			t.Errorf("response_types_supported = %s", got)
		}
		if got, _ := json.Marshal(d["grant_types_supported"]); string(got) != `["authorization_code","refresh_token","client_credentials"]` {
			t.Errorf("grant_types_supported = %s", got)
		}
		if got, _ := json.Marshal(d["token_endpoint_auth_methods_supported"]); string(got) != `["none","client_secret_basic","private_key_jwt"]` {
			t.Errorf("token_endpoint_auth_methods_supported = %s", got)
		}
		if _, ok := d["introspection_endpoint"]; ok {
			t.Error("introspection_endpoint is in the document")
		}
		if got, _ := json.Marshal(d["id_token_signing_alg_values_supported"]); string(got) != `["RS256","ES256"]` {
			t.Errorf("id_token_signing_alg_values_supported = %s", got)
		}
	}
	// The current key and the next key of each algorithm.
	resp := e.get("/oauth2/jwks", "", nil)
	set := readJSON(t, resp)
	if ks, _ := set["keys"].([]any); len(ks) != 4 {
		t.Fatalf("jwks = %v", set)
	}
}

func TestAuthorizeCodeFlowAndUserinfo(t *testing.T) {
	e := newEnv(t)
	ident, sess, cookie := e.signIn("ada@example.com", "Ada Lovelace")
	verifier, challenge := pkce()
	code := e.authorize(cookie, "openid profile email offline_access", challenge)

	// A wrong verifier fails, and the code is then used.
	status, body := e.post("/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect},
		"client_id": {spaClient}, "code_verifier": {verifier + "x"},
	}, "", "")
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %v", status, body)
	}

	code = e.authorize(cookie, "openid profile email offline_access", challenge)
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect},
		"client_id": {spaClient}, "code_verifier": {verifier},
	}
	status, body = e.post("/oauth2/token", form, "", "")
	if status != http.StatusOK {
		t.Fatalf("token: %d %v", status, body)
	}
	if body["token_type"] != "Bearer" || body["scope"] != "openid profile email offline_access" ||
		body["refresh_token"] == nil || body["id_token"] == nil || body["expires_in"] != float64(900) {
		t.Fatalf("token response = %v", body)
	}
	at, typ := e.claims(body["access_token"].(string))
	if typ != "at+jwt" {
		t.Fatalf("access token typ = %q", typ)
	}
	if at["iss"] != e.ten.Issuer || at["sub"] != ident.ID || at["aud"] != e.ten.Issuer || at["client_id"] != spaClient ||
		at["sid"] != sess.ID || at["acr"] != session.AAL1 || at["scope"] != "openid profile email offline_access" ||
		at["jti"] == nil || at["auth_time"] == nil {
		t.Fatalf("access token claims = %v", at)
	}
	idt, typ := e.claims(body["id_token"].(string))
	if typ != "JWT" {
		t.Fatalf("ID token typ = %q", typ)
	}
	if idt["aud"] != spaClient || idt["azp"] != spaClient || idt["nonce"] != "n1" || idt["sub"] != ident.ID ||
		idt["email"] != "ada@example.com" || idt["email_verified"] != true || idt["name"] != "Ada Lovelace" ||
		idt["at_hash"] == nil || idt["sid"] != sess.ID {
		t.Fatalf("ID token claims = %v", idt)
	}

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req, _ := http.NewRequest(method, e.srv.URL+"/oauth2/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+body["access_token"].(string))
		resp, err := e.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		ui := readJSON(t, resp)
		if resp.StatusCode != http.StatusOK || ui["sub"] != ident.ID || ui["email"] != "ada@example.com" ||
			ui["name"] != "Ada Lovelace" {
			t.Fatalf("userinfo %s: %d %v", method, resp.StatusCode, ui)
		}
	}
	resp := e.get("/oauth2/userinfo", "", http.Header{"Authorization": {"Bearer not-a-token"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("userinfo with a bad token: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}

	// The code is valid one time only (TestCodeReuseRevokesSession examines the
	// revocation).
	if status, body := e.post("/oauth2/token", form, "", ""); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("second exchange: %d %v", status, body)
	}
}

func TestAuthorizeWithoutSession(t *testing.T) {
	e := newEnv(t)
	_, challenge := pkce()
	q := url.Values{
		"response_type": {"code"}, "client_id": {spaClient}, "redirect_uri": {spaRedirect}, "scope": {"openid"},
		"state": {"s"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}, "prompt": {"login"},
	}
	resp := e.get("/oauth2/authorize?"+q.Encode(), "", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != uiURL+"/sign-in?flow=flw_test" {
		t.Fatalf("authorize: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	back, err := url.Parse(e.flows.returnTo)
	if err != nil || !strings.HasPrefix(e.flows.returnTo, e.ten.Issuer+"/oauth2/authorize?") ||
		back.Query().Has("prompt") || back.Query().Get("code_challenge") != challenge || e.flows.client != spaClient {
		t.Fatalf("returnTo = %q", e.flows.returnTo)
	}

	// prompt=none without a session.
	q.Set("prompt", "none")
	resp = e.get("/oauth2/authorize?"+q.Encode(), "", nil)
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || loc.Query().Get("error") != "login_required" || loc.Query().Get("state") != "s" {
		t.Fatalf("prompt=none: %d %s", resp.StatusCode, loc)
	}

	// No PKCE: an error redirect.
	q.Del("prompt")
	q.Del("code_challenge")
	resp = e.get("/oauth2/authorize?"+q.Encode(), "", nil)
	resp.Body.Close()
	loc, _ = url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || loc.Query().Get("error") != "invalid_request" {
		t.Fatalf("no PKCE: %d %s", resp.StatusCode, loc)
	}

	// An unknown redirect URI: a problem, no redirect.
	q.Set("code_challenge", challenge)
	q.Set("redirect_uri", "https://evil.example/cb")
	resp = e.get("/oauth2/authorize?"+q.Encode(), "", nil)
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
		t.Fatalf("bad redirect URI: %d", resp.StatusCode)
	}
	if p := readJSON(t, resp); p["code"] != "invalid_request" {
		t.Fatalf("bad redirect URI problem = %v", p)
	}

	// An unknown client.
	q.Set("client_id", "cli_nobody")
	resp = e.get("/oauth2/authorize?"+q.Encode(), "", nil)
	if p := readJSON(t, resp); resp.StatusCode != http.StatusBadRequest || p["code"] != "invalid_client" {
		t.Fatalf("unknown client: %d %v", resp.StatusCode, p)
	}
}

func (e *env) codeTokens(cookie, scope string) map[string]any {
	e.t.Helper()
	verifier, challenge := pkce()
	code := e.authorize(cookie, scope, challenge)
	status, body := e.post("/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect},
		"client_id": {spaClient}, "code_verifier": {verifier},
	}, "", "")
	if status != http.StatusOK {
		e.t.Fatalf("token: %d %v", status, body)
	}
	return body
}

func TestRefreshRotationAndReuse(t *testing.T) {
	e := newEnv(t)
	ident, sess, cookie := e.signIn("bob@example.com", "Bob")
	first := e.codeTokens(cookie, "openid offline_access")
	rt1 := first["refresh_token"].(string)

	refresh := func(rt string) (int, map[string]any) {
		return e.post("/oauth2/token", url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {spaClient},
		}, "", "")
	}
	status, second := refresh(rt1)
	if status != http.StatusOK || second["refresh_token"] == nil || second["refresh_token"] == rt1 {
		t.Fatalf("refresh: %d %v", status, second)
	}
	at, _ := e.claims(second["access_token"].(string))
	if at["sid"] != sess.ID || at["sub"] != ident.ID {
		t.Fatalf("refreshed access token = %v", at)
	}
	rt2 := second["refresh_token"].(string)

	// A narrower scope is permitted; a wider scope is not.
	if status, body := e.post("/oauth2/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {rt2}, "client_id": {spaClient}, "scope": {"openid email"},
	}, "", ""); status != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Fatalf("wider scope: %d %v", status, body)
	}

	// Reuse of rt1.
	if status, body := refresh(rt1); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("reuse: %d %v", status, body)
	}
	got, err := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.RevokedAt == nil || got.RevokeCause == nil || *got.RevokeCause != session.CauseRefreshReuse {
		t.Fatalf("the session is not revoked: %+v", got)
	}
	if status, body := refresh(rt2); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("rotated token after reuse: %d %v", status, body)
	}
	evs, _, err := e.s.Q().ListAuditEvents(e.ctx, e.ten.ID, store.AuditFilter{Action: "risk.decision"}, store.Page{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) == 0 || !slices.Contains(evs[0].CauseCodes, risk.CauseRefreshReuse) {
		t.Fatalf("no risk.decision audit event with refresh_token_reuse: %+v", evs)
	}

	// The access token of the revoked session no longer works at userinfo.
	resp := e.get("/oauth2/userinfo", "", http.Header{"Authorization": {"Bearer " + second["access_token"].(string)}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("userinfo after revoke: %d", resp.StatusCode)
	}
}

func TestClientCredentialsBasic(t *testing.T) {
	e := newEnv(t)
	status, body := e.post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"orders:read"}},
		svcClient, svcSecret)
	if status != http.StatusOK || body["scope"] != "orders:read" || body["refresh_token"] != nil || body["id_token"] != nil {
		t.Fatalf("client_credentials: %d %v", status, body)
	}
	at, typ := e.claims(body["access_token"].(string))
	if typ != "at+jwt" || at["sub"] != svcClient || at["client_id"] != svcClient || at["sid"] != nil || at["amr"] != nil {
		t.Fatalf("access token = %s %v", typ, at)
	}
	if status, body := e.post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}}, svcClient, "wrong"); status != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("wrong secret: %d %v", status, body)
	}
	if status, body := e.post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"admin"}}, svcClient, svcSecret); status != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Fatalf("bad scope: %d %v", status, body)
	}
	if status, body := e.post("/oauth2/token", url.Values{"grant_type": {"password"}}, svcClient, svcSecret); status != http.StatusBadRequest || body["error"] != "unsupported_grant_type" {
		t.Fatalf("password grant: %d %v", status, body)
	}
	if status, body := e.post("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {"x"}}, svcClient, svcSecret); status != http.StatusBadRequest || body["error"] != "unauthorized_client" {
		t.Fatalf("grant not permitted: %d %v", status, body)
	}
}

func (e *env) assertion(aud string, exp time.Time) string {
	e.t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: e.jwtKey, KeyID: "k1"}}, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{
		"iss": jwtClient, "sub": jwtClient, "aud": aud, "exp": exp.Unix(), "iat": time.Now().Unix(), "jti": id.Secret(8),
	})
	obj, err := signer.Sign(payload)
	if err != nil {
		e.t.Fatal(err)
	}
	s, _ := obj.CompactSerialize()
	return s
}

func TestPrivateKeyJWT(t *testing.T) {
	e := newEnv(t)
	for _, aud := range []string{e.ten.Issuer, e.ten.Issuer + "/oauth2/token"} {
		status, body := e.post("/oauth2/token", url.Values{
			"grant_type": {"client_credentials"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion": {e.assertion(aud, time.Now().Add(5*time.Minute))},
		}, "", "")
		if status != http.StatusOK || body["scope"] != "orders:read" {
			t.Fatalf("private_key_jwt aud %s: %d %v", aud, status, body)
		}
	}
	for name, a := range map[string]string{
		"wrong audience": e.assertion("https://other.example", time.Now().Add(5*time.Minute)),
		"expired":        e.assertion(e.ten.Issuer, time.Now().Add(-5*time.Minute)),
	} {
		status, body := e.post("/oauth2/token", url.Values{
			"grant_type": {"client_credentials"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion": {a},
		}, "", "")
		if status != http.StatusUnauthorized || body["error"] != "invalid_client" {
			t.Fatalf("%s: %d %v", name, status, body)
		}
	}
}

func TestRevoke(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("cy@example.com", "Cy")
	tok := e.codeTokens(cookie, "openid offline_access")
	rt := tok["refresh_token"].(string)
	// Another client cannot revoke the token.
	if status, _ := e.post("/oauth2/revoke", url.Values{"token": {rt}}, svcClient, svcSecret); status != http.StatusOK {
		t.Fatalf("revoke by another client: %d", status)
	}
	if status, body := e.post("/oauth2/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {spaClient},
	}, "", ""); status != http.StatusOK {
		t.Fatalf("refresh after a revoke by another client: %d %v", status, body)
	} else {
		rt = body["refresh_token"].(string)
	}
	if status, _ := e.post("/oauth2/revoke", url.Values{"token": {rt}, "client_id": {spaClient}}, "", ""); status != http.StatusOK {
		t.Fatalf("revoke: %d", status)
	}
	if status, body := e.post("/oauth2/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {spaClient},
	}, "", ""); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("refresh after revoke: %d %v", status, body)
	}
	// An access token and an unknown token give 200.
	for _, v := range []string{tok["access_token"].(string), "unknown"} {
		if status, _ := e.post("/oauth2/revoke", url.Values{"token": {v}, "client_id": {spaClient}}, "", ""); status != http.StatusOK {
			t.Fatalf("revoke %q: %d", v, status)
		}
	}
	if status, body := e.post("/oauth2/revoke", url.Values{"token": {"x"}}, svcClient, "wrong"); status != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("revoke with a bad client: %d %v", status, body)
	}
}

func TestEndSession(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("di@example.com", "Di")
	tok := e.codeTokens(cookie, "openid")
	q := url.Values{
		"id_token_hint": {tok["id_token"].(string)}, "post_logout_redirect_uri": {spaPostLogout}, "state": {"bye"},
	}
	resp := e.get("/oauth2/end_session?"+q.Encode(), cookie, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != spaPostLogout+"?state=bye" {
		t.Fatalf("end_session: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	cleared := false
	for _, c := range resp.Cookies() {
		cleared = cleared || (c.Name == session.CookieBase && c.MaxAge < 0)
	}
	if !cleared {
		t.Fatal("the session cookie is not cleared")
	}
	got, _ := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if got.RevokedAt == nil || *got.RevokeCause != session.CauseSignOut {
		t.Fatalf("session = %+v", got)
	}

	// A post-logout URI that is not registered.
	q.Set("post_logout_redirect_uri", "https://evil.example/")
	resp = e.get("/oauth2/end_session?"+q.Encode(), "", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad post-logout URI: %d", resp.StatusCode)
	}

	// No URI: JSON.
	resp = e.get("/oauth2/end_session", "", nil)
	if b := readJSON(t, resp); resp.StatusCode != http.StatusOK || b["signed_out"] != true {
		t.Fatalf("end_session without URI: %d %v", resp.StatusCode, b)
	}
}

func TestNativeCode(t *testing.T) {
	e := newEnv(t)
	_, sess, _ := e.signIn("ed@example.com", "Ed")
	c, err := e.s.Q().GetClient(e.ctx, e.ten.ID, spaClient)
	if err != nil {
		t.Fatal(err)
	}
	verifier, challenge := pkce()
	var code string
	err = e.s.Tx(e.ctx, func(q *store.Q) error {
		var err error
		code, err = e.p.IssueNativeCode(e.ctx, q, e.ten, c, sess, flow.NativeAuth{
			CodeChallenge: challenge, CodeChallengeMethod: "S256", Scope: "openid email admin", Nonce: "nn",
		})
		return err
	})
	if err != nil || code == "" {
		t.Fatalf("IssueNativeCode: %q %v", code, err)
	}
	// A redirect_uri that the code does not have fails.
	if status, body := e.post("/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {spaClient}, "code_verifier": {verifier},
		"redirect_uri": {spaRedirect},
	}, "", ""); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("native with redirect_uri: %d %v", status, body)
	}
	err = e.s.Tx(e.ctx, func(q *store.Q) error {
		var err error
		code, err = e.p.IssueNativeCode(e.ctx, q, e.ten, c, sess, flow.NativeAuth{
			CodeChallenge: challenge, Scope: "openid email admin", Nonce: "nn",
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	status, body := e.post("/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {spaClient}, "code_verifier": {verifier},
	}, "", "")
	if status != http.StatusOK || body["scope"] != "openid email" || body["refresh_token"] != nil {
		t.Fatalf("native exchange: %d %v", status, body)
	}
	idt, _ := e.claims(body["id_token"].(string))
	if idt["nonce"] != "nn" || idt["email"] != "ed@example.com" {
		t.Fatalf("native ID token = %v", idt)
	}
	// No PKCE challenge.
	err = e.s.Tx(e.ctx, func(q *store.Q) error {
		_, err := e.p.IssueNativeCode(e.ctx, q, e.ten, c, sess, flow.NativeAuth{Scope: "openid"})
		return err
	})
	if err == nil {
		t.Fatal("IssueNativeCode without a challenge gives no error")
	}
	// A redirect URI that the client does not have.
	err = e.s.Tx(e.ctx, func(q *store.Q) error {
		_, err := e.p.IssueNativeCode(e.ctx, q, e.ten, c, sess, flow.NativeAuth{
			CodeChallenge: challenge, Scope: "openid", RedirectURI: "https://evil.example/cb",
		})
		return err
	})
	if err == nil {
		t.Fatal("IssueNativeCode with an unknown redirect URI gives no error")
	}
	// A registered redirect URI: the token request must send the same value.
	err = e.s.Tx(e.ctx, func(q *store.Q) error {
		var err error
		code, err = e.p.IssueNativeCode(e.ctx, q, e.ten, c, sess, flow.NativeAuth{
			CodeChallenge: challenge, Scope: "openid", RedirectURI: spaRedirect,
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if status, body := e.post("/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {spaClient}, "code_verifier": {verifier},
		"redirect_uri": {spaRedirect},
	}, "", ""); status != http.StatusOK {
		t.Fatalf("native exchange with redirect_uri: %d %v", status, body)
	}
}

func TestAuthorizeReauthentication(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("fay@example.com", "Fay")
	_, challenge := pkce()
	base := url.Values{
		"response_type": {"code"}, "client_id": {spaClient}, "redirect_uri": {spaRedirect}, "scope": {"openid"},
		"state": {"s"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	for name, extra := range map[string]url.Values{
		"prompt=login": {"prompt": {"login"}},
		"max_age=0":    {"max_age": {"0"}},
	} {
		q := url.Values{}
		for k, v := range base {
			q[k] = v
		}
		for k, v := range extra {
			q[k] = v
		}
		e.flows.returnTo = ""
		resp := e.get("/oauth2/authorize?"+q.Encode(), cookie, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != uiURL+"/sign-in?flow=flw_test" {
			t.Fatalf("%s: %d %s", name, resp.StatusCode, resp.Header.Get("Location"))
		}
		back, _ := url.Parse(e.flows.returnTo)
		if back.Query().Has("prompt") || back.Query().Has("max_age") {
			t.Fatalf("%s: returnTo = %s", name, e.flows.returnTo)
		}
		// The return URL with the session gives a code.
		resp = e.get(strings.TrimPrefix(e.flows.returnTo, e.ten.Issuer), cookie, nil)
		resp.Body.Close()
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != http.StatusFound || loc.Query().Get("code") == "" {
			t.Fatalf("%s: return: %d %s", name, resp.StatusCode, loc)
		}
	}
}

// TestThirdPartyClientGetsNoCode makes sure that a client that is not first-party
// gets no code and no tokens of a person, because release 0.1 has no consent screen.
func TestThirdPartyClientGetsNoCode(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	third := &store.Client{TenantID: e.ten.ID, ID: "cli_third", Name: "Third party", FirstParty: false,
		RedirectURIs: []string{"https://third.example.com/cb"}, GrantTypes: []string{"authorization_code", "refresh_token"},
		Scopes: []string{"openid", "offline_access"}, TokenEndpointAuthMethod: "none", IDTokenAlg: "RS256"}
	if err := e.s.Q().CreateClient(ctx, third); err != nil {
		t.Fatal(err)
	}
	_, _, cookie := e.signIn("ada@example.com", "Ada")
	_, challenge := pkce()
	q := url.Values{
		"response_type": {"code"}, "client_id": {"cli_third"}, "redirect_uri": {"https://third.example.com/cb"},
		"scope": {"openid"}, "state": {"st1"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	resp := e.get("/oauth2/authorize?"+q.Encode(), cookie, nil)
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("status %d location %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if loc.Query().Get("error") != "unauthorized_client" || loc.Query().Get("code") != "" ||
		loc.Query().Get("error_uri") != "https://docs.oathid.dev/errors/consent_not_supported" {
		t.Fatalf("location %s", loc)
	}
	// The token endpoint also refuses the refresh grant for the client.
	st, body := e.post("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "client_id": {"cli_third"}}, "", "")
	if st != http.StatusBadRequest || body["error"] != "unauthorized_client" {
		t.Fatalf("token: %d %v", st, body)
	}
}

// TestEndSessionPost makes sure that the end session endpoint accepts POST with a
// form body, as OIDC RP-Initiated Logout requires.
func TestEndSessionPost(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("post@example.com", "Po")
	tok := e.codeTokens(cookie, "openid")
	form := url.Values{
		"id_token_hint": {tok["id_token"].(string)}, "post_logout_redirect_uri": {spaPostLogout}, "state": {"bye"},
	}
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/oauth2/end_session", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: session.CookieBase, Value: cookie})
	resp, err := e.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != spaPostLogout+"?state=bye" {
		t.Fatalf("end_session POST: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	got, _ := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if got.RevokedAt == nil {
		t.Fatal("the session is not revoked")
	}
}

// TestPrivateKeyJWTReplay makes sure that a client assertion works one time only,
// and that an assertion without jti or with an expiry too far in the future fails.
func TestPrivateKeyJWTReplay(t *testing.T) {
	e := newEnv(t)
	signed := func(claims map[string]any) string {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: e.jwtKey, KeyID: "k1"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(claims)
		obj, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := obj.CompactSerialize()
		return s
	}
	use := func(a string) (int, map[string]any) {
		return e.post("/oauth2/token", url.Values{
			"grant_type": {"client_credentials"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion": {a},
		}, "", "")
	}
	a := e.assertion(e.ten.Issuer, time.Now().Add(5*time.Minute))
	if st, body := use(a); st != http.StatusOK {
		t.Fatalf("first use: %d %v", st, body)
	}
	if st, body := use(a); st != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("replay: %d %v", st, body)
	}
	base := map[string]any{"iss": jwtClient, "sub": jwtClient, "aud": e.ten.Issuer, "iat": time.Now().Unix()}
	noJTI := map[string]any{"exp": time.Now().Add(5 * time.Minute).Unix()}
	farExp := map[string]any{"exp": time.Now().Add(2 * time.Hour).Unix(), "jti": id.Secret(8)}
	for name, extra := range map[string]map[string]any{"no jti": noJTI, "exp too far": farExp} {
		claims := map[string]any{}
		for k, v := range base {
			claims[k] = v
		}
		for k, v := range extra {
			claims[k] = v
		}
		if st, body := use(signed(claims)); st != http.StatusUnauthorized || body["error"] != "invalid_client" {
			t.Fatalf("%s: %d %v", name, st, body)
		}
	}
}
