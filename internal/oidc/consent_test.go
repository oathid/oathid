package oidc_test

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/store"
)

const (
	thirdClient   = "cli_third"
	thirdRedirect = "https://third.example.com/cb"
)

// addThirdParty adds a public client without the first-party flag.
func (e *env) addThirdParty() *store.Client {
	e.t.Helper()
	c := &store.Client{TenantID: e.ten.ID, ID: thirdClient, Name: "Third app", RedirectURIs: []string{thirdRedirect},
		GrantTypes: []string{"authorization_code", "refresh_token"}, Scopes: []string{"openid", "email", "offline_access"},
		TokenEndpointAuthMethod: "none", IDTokenAlg: "RS256"}
	if err := e.s.Q().CreateClient(e.ctx, c); err != nil {
		e.t.Fatal(err)
	}
	return c
}

// grantConsent stores a consent of the identity for the third-party client with the
// policy version and the scopes. The database clock gives the grant time.
func (e *env) grantConsent(identityID, version string, scopes ...string) {
	e.t.Helper()
	if err := e.s.Q().GrantConsent(e.ctx, &store.Consent{TenantID: e.ten.ID, IdentityID: identityID, ClientID: thirdClient,
		Purpose: store.ConsentPurposeClientAccess, PolicyVersion: version, Scopes: scopes}); err != nil {
		e.t.Fatal(err)
	}
}

// moveGrant moves the grant time of the consent by d, as if the grant occurred at a
// different time.
func (e *env) moveGrant(identityID string, d time.Duration) {
	e.t.Helper()
	if _, err := e.s.Pool().Exec(e.ctx, `UPDATE consents SET granted_at = granted_at + make_interval(secs => $4)
		WHERE tenant_id = $1 AND identity_id = $2 AND client_id = $3`, e.ten.ID, identityID, thirdClient, d.Seconds()); err != nil {
		e.t.Fatal(err)
	}
}

// thirdAuthorize sends an authorize request of the third-party client and returns
// the location of the redirect.
func (e *env) thirdAuthorize(cookie, scope, challenge string, extra url.Values) *url.URL {
	e.t.Helper()
	q := url.Values{
		"response_type": {"code"}, "client_id": {thirdClient}, "redirect_uri": {thirdRedirect}, "scope": {scope},
		"state": {"st3"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	for k, v := range extra {
		q[k] = v
	}
	resp := e.get("/oauth2/authorize?"+q.Encode(), cookie, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("authorize: status %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		e.t.Fatal(err)
	}
	return loc
}

// thirdToken sends a code of the third-party client to the token endpoint.
func (e *env) thirdToken(code, verifier string) (int, map[string]any) {
	e.t.Helper()
	return e.post("/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {thirdRedirect},
		"client_id": {thirdClient}, "code_verifier": {verifier},
	}, "", "")
}

// TestThirdPartyAuthorizeConsent makes sure that the authorize endpoint gives a
// client without the first-party flag a code only with a consent that covers the
// requested scopes. Without such a consent, it starts the consent flow. For
// prompt=none, it returns the error consent_required. prompt=consent always shows the
// consent step.
func TestThirdPartyAuthorizeConsent(t *testing.T) {
	e := newEnv(t)
	e.addThirdParty()
	ident, sess, cookie := e.signIn("ada@example.com", "Ada")
	verifier, challenge := pkce()

	// No consent: the consent flow for the session, with the scopes that the client has.
	loc := e.thirdAuthorize(cookie, "openid email profile", challenge, nil)
	if loc.String() != uiURL+"/sign-in?flow=flw_consent" {
		t.Fatalf("location %s", loc)
	}
	cr := e.flows.consent
	if cr == nil || e.flows.session != sess.ID || e.flows.client != thirdClient || cr.ClientName != "Third app" ||
		!slices.Equal(cr.Scopes, []string{"openid", "email"}) || cr.RedirectURI != thirdRedirect || cr.State != "st3" || cr.Force {
		t.Fatalf("consent request %+v, flows %+v", cr, e.flows)
	}
	if !strings.HasPrefix(e.flows.returnTo, e.ten.Issuer+"/oauth2/authorize?") {
		t.Fatalf("return to %s", e.flows.returnTo)
	}
	// prompt=none cannot show the consent step.
	loc = e.thirdAuthorize(cookie, "openid", challenge, url.Values{"prompt": {"none"}})
	if !strings.HasPrefix(loc.String(), thirdRedirect+"?") || loc.Query().Get("error") != "consent_required" ||
		loc.Query().Get("state") != "st3" || loc.Query().Get("code") != "" {
		t.Fatalf("prompt none: location %s", loc)
	}

	// With a consent: a code, and the code gives tokens.
	e.grantConsent(ident.ID, "1", "openid", "email")
	e.flows.consent, e.flows.session = nil, ""
	loc = e.thirdAuthorize(cookie, "openid email", challenge, nil)
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "st3" || e.flows.consent != nil {
		t.Fatalf("with a consent: location %s", loc)
	}
	if st, body := e.thirdToken(code, verifier); st != http.StatusOK || body["access_token"] == nil || body["id_token"] == nil {
		t.Fatalf("token: %d %v", st, body)
	}
	// A scope that the consent does not have: the consent step with all requested scopes.
	loc = e.thirdAuthorize(cookie, "openid email offline_access", challenge, nil)
	if loc.Query().Get("flow") != "flw_consent" || !slices.Equal(e.flows.consent.Scopes, []string{"openid", "email", "offline_access"}) {
		t.Fatalf("new scope: location %s, consent %+v", loc, e.flows.consent)
	}
	// prompt=consent: the consent step also with a consent.
	loc = e.thirdAuthorize(cookie, "openid", challenge, url.Values{"prompt": {"consent"}})
	if loc.Query().Get("flow") != "flw_consent" || !e.flows.consent.Force || strings.Contains(e.flows.returnTo, "prompt") {
		t.Fatalf("prompt consent: location %s, consent %+v, return to %s", loc, e.flows.consent, e.flows.returnTo)
	}

	// Without a session: the sign_in flow gets the consent request.
	loc = e.thirdAuthorize("", "openid", challenge, nil)
	if loc.Query().Get("flow") != "flw_test" || e.flows.consent == nil || e.flows.session != "" {
		t.Fatalf("without a session: location %s, flows %+v", loc, e.flows)
	}
	// A first-party client gets no consent request.
	e.authorize(cookie, "openid", challenge)
	resp := e.get("/oauth2/authorize?"+url.Values{
		"response_type": {"code"}, "client_id": {spaClient}, "redirect_uri": {spaRedirect}, "scope": {"openid"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}.Encode(), "", nil)
	resp.Body.Close()
	if e.flows.client != spaClient || e.flows.consent != nil {
		t.Fatalf("first-party client: flows %+v", e.flows)
	}
}

// TestThirdPartyTokensNeedConsent revokes the consent of a person for a client
// without the first-party flag. Then the token endpoint must refuse a code and a
// refresh token of the client, and the userinfo endpoint must refuse its access
// tokens. The revocation in the store does not revoke the refresh tokens: the checks
// of the token endpoint refuse them alone. A new consent does not make the tokens
// from before the revocation valid again.
func TestThirdPartyTokensNeedConsent(t *testing.T) {
	e := newEnv(t)
	e.addThirdParty()
	ident, _, cookie := e.signIn("ada@example.com", "Ada")
	verifier, challenge := pkce()
	e.grantConsent(ident.ID, "1", "openid", "email", "offline_access")

	code := e.thirdAuthorize(cookie, "openid email offline_access", challenge, nil).Query().Get("code")
	st, tok := e.thirdToken(code, verifier)
	if st != http.StatusOK || tok["refresh_token"] == nil {
		t.Fatalf("token: %d %v", st, tok)
	}
	userinfo := func(accessToken string) int {
		t.Helper()
		resp := e.get("/oauth2/userinfo", "", http.Header{"Authorization": {"Bearer " + accessToken}})
		resp.Body.Close()
		return resp.StatusCode
	}
	refresh := func(rt, scope string) (int, map[string]any) {
		t.Helper()
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {thirdClient}}
		if scope != "" {
			form.Set("scope", scope)
		}
		return e.post("/oauth2/token", form, "", "")
	}
	if got := userinfo(tok["access_token"].(string)); got != http.StatusOK {
		t.Fatalf("userinfo with the consent: %d", got)
	}
	st, refreshed := refresh(tok["refresh_token"].(string), "")
	if st != http.StatusOK {
		t.Fatalf("refresh with the consent: %d %v", st, refreshed)
	}
	rt := refreshed["refresh_token"].(string)
	pending := e.thirdAuthorize(cookie, "openid email", challenge, nil).Query().Get("code")

	if _, err := e.s.Q().RevokeConsent(e.ctx, e.ten.ID, ident.ID, thirdClient, time.Now()); err != nil {
		t.Fatal(err)
	}
	if st, body := refresh(rt, ""); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("refresh after the revocation: %d %v", st, body)
	}
	if got := userinfo(refreshed["access_token"].(string)); got != http.StatusUnauthorized {
		t.Fatalf("userinfo after the revocation: %d", got)
	}

	// A new consent. The code, the refresh token and the access token from before the
	// revocation stay refused. The grant time is after the clock allowance of the
	// access token check.
	e.grantConsent(ident.ID, "1", "openid", "email", "offline_access")
	e.moveGrant(ident.ID, 10*time.Second)
	if st, body := e.thirdToken(pending, verifier); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("code from before the revocation: %d %v", st, body)
	}
	if st, body := refresh(rt, ""); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("refresh token from before the revocation: %d %v", st, body)
	}
	if got := userinfo(refreshed["access_token"].(string)); got != http.StatusUnauthorized {
		t.Fatalf("access token from before the revocation: %d", got)
	}
	e.moveGrant(ident.ID, -time.Minute)

	// A new policy version with fewer scopes: a refresh token of the consent gives only
	// the scopes of the new consent. An access token with a scope that the consent does
	// not have is refused.
	code = e.thirdAuthorize(cookie, "openid email offline_access", challenge, nil).Query().Get("code")
	st, tok = e.thirdToken(code, verifier)
	if st != http.StatusOK || tok["refresh_token"] == nil {
		t.Fatalf("token with the new consent: %d %v", st, tok)
	}
	e.grantConsent(ident.ID, "2", "openid", "offline_access")
	if st, body := refresh(tok["refresh_token"].(string), ""); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("refresh with all scopes after a narrow consent: %d %v", st, body)
	}
	if st, body := refresh(tok["refresh_token"].(string), "openid offline_access"); st != http.StatusOK {
		t.Fatalf("refresh with the remaining scopes: %d %v", st, body)
	}
	if got := userinfo(tok["access_token"].(string)); got != http.StatusUnauthorized {
		t.Fatalf("userinfo with a scope that the consent does not have: %d", got)
	}
}
