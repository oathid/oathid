package oidc_test

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// setClient changes the stored client with f, as an administrator does.
func (e *env) setClient(clientID string, f func(c *store.Client)) {
	e.t.Helper()
	c, err := e.s.Q().GetClient(e.ctx, e.ten.ID, clientID)
	if err != nil {
		e.t.Fatal(err)
	}
	f(c)
	if err := e.s.Q().UpdateClient(e.ctx, c, c.Version); err != nil {
		e.t.Fatal(err)
	}
}

// setScopes sets the scopes of the stored client.
func (e *env) setScopes(clientID string, scopes ...string) {
	e.t.Helper()
	e.setClient(clientID, func(c *store.Client) { c.Scopes = scopes })
}

// storedScopes returns the scopes that the store keeps for a refresh token.
func (e *env) storedScopes(refreshToken string) []string {
	e.t.Helper()
	rt, err := e.s.Q().GetRefreshTokenByHash(e.ctx, e.ten.ID, id.Hash(refreshToken))
	if err != nil {
		e.t.Fatal(err)
	}
	return rt.Scopes
}

// refreshAs sends a refresh token of a public client to the token endpoint, with
// the scope parameter if scope is not empty.
func (e *env) refreshAs(clientID, refreshToken, scope string) (int, map[string]any) {
	e.t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {clientID}}
	if scope != "" {
		form.Set("scope", scope)
	}
	return e.post("/oauth2/token", form, "", "")
}

// userinfoAs sends an access token to the userinfo endpoint and returns the status
// and the body.
func (e *env) userinfoAs(accessToken string) (int, map[string]any) {
	e.t.Helper()
	resp := e.get("/oauth2/userinfo", "", http.Header{"Authorization": {"Bearer " + accessToken}})
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	return resp.StatusCode, readJSON(e.t, resp)
}

// TestRefreshAppliesClientScopes removes a scope from a client. Then a refresh
// gives an access token and an ID token without that scope, and the new refresh
// token stores the smaller set. When the client gets the scope again, the refresh
// tokens of that family do not get it.
func TestRefreshAppliesClientScopes(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("ada@example.com", "Ada Lovelace")
	tok := e.codeTokens(cookie, "openid profile email offline_access")

	e.setScopes(spaClient, "openid", "profile", "offline_access")
	st, body := e.refreshAs(spaClient, tok["refresh_token"].(string), "")
	if st != http.StatusOK || body["scope"] != "openid profile offline_access" || body["id_token"] == nil {
		t.Fatalf("refresh after the removal: %d %v", st, body)
	}
	at, _ := e.claims(body["access_token"].(string))
	idt, _ := e.claims(body["id_token"].(string))
	if at["scope"] != "openid profile offline_access" || idt["email"] != nil || idt["name"] != "Ada Lovelace" {
		t.Fatalf("access token %v, ID token %v", at, idt)
	}
	rt := body["refresh_token"].(string)
	if got := e.storedScopes(rt); !slices.Equal(got, []string{"openid", "profile", "offline_access"}) {
		t.Fatalf("stored scopes after the removal = %v", got)
	}

	// The client gets the scope again. The refresh tokens of the family do not get it.
	e.setScopes(spaClient, "openid", "profile", "email", "offline_access")
	st, body = e.refreshAs(spaClient, rt, "")
	if st != http.StatusOK || body["scope"] != "openid profile offline_access" {
		t.Fatalf("refresh after the new grant of the scope: %d %v", st, body)
	}
	idt, _ = e.claims(body["id_token"].(string))
	if idt["email"] != nil {
		t.Fatalf("ID token after the new grant of the scope = %v", idt)
	}
	rt = body["refresh_token"].(string)
	if got := e.storedScopes(rt); !slices.Equal(got, []string{"openid", "profile", "offline_access"}) {
		t.Fatalf("stored scopes after the new grant of the scope = %v", got)
	}
	if st, body := e.refreshAs(spaClient, rt, "openid email"); st != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Fatalf("refresh for the lost scope: %d %v", st, body)
	}
}

// TestRefreshScopeParameter examines the scope parameter of a refresh (RFC 6749
// section 6). A request for fewer scopes gives tokens for these scopes, and the new
// refresh token keeps the full grant. A scope of the client outside the grant gives
// invalid_scope. The tokens get only the requested scopes that the client has, also
// when the refresh token does not have a lost scope. If the client has none of them,
// the refresh gives invalid_scope.
func TestRefreshScopeParameter(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("ada@example.com", "Ada Lovelace")
	tok := e.codeTokens(cookie, "openid profile email offline_access")
	rt := tok["refresh_token"].(string)

	st, body := e.refreshAs(spaClient, rt, "openid profile")
	if st != http.StatusOK || body["scope"] != "openid profile" {
		t.Fatalf("refresh for fewer scopes: %d %v", st, body)
	}
	at, _ := e.claims(body["access_token"].(string))
	idt, _ := e.claims(body["id_token"].(string))
	if at["scope"] != "openid profile" || idt["email"] != nil || idt["name"] != "Ada Lovelace" {
		t.Fatalf("access token %v, ID token %v", at, idt)
	}
	rt = body["refresh_token"].(string)
	if got := e.storedScopes(rt); !slices.Equal(got, []string{"openid", "profile", "email", "offline_access"}) {
		t.Fatalf("stored scopes after a refresh for fewer scopes = %v", got)
	}

	// A scope of the client outside the grant: invalid_scope. A scope that the
	// client does not have is ignored.
	e.setScopes(spaClient, "openid", "profile", "email", "offline_access", "address")
	if st, body := e.refreshAs(spaClient, rt, "openid address"); st != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Fatalf("refresh for a scope outside the grant: %d %v", st, body)
	}
	e.setScopes(spaClient, "openid", "profile", "email", "offline_access")
	st, body = e.refreshAs(spaClient, rt, "openid address")
	if st != http.StatusOK || body["scope"] != "openid" {
		t.Fatalf("refresh for a scope that the client does not have: %d %v", st, body)
	}
	rt = body["refresh_token"].(string)
	// Only scopes of the grant that the client lost: invalid_scope. A refused
	// refresh does not use the refresh token.
	e.setScopes(spaClient, "openid", "profile", "offline_access")
	if st, body := e.refreshAs(spaClient, rt, "email"); st != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Fatalf("refresh for a scope that the client lost: %d %v", st, body)
	}
	// A scope that the client lost and a scope that the client has: the tokens
	// get only the second scope.
	st, body = e.refreshAs(spaClient, rt, "openid email")
	if st != http.StatusOK || body["scope"] != "openid" {
		t.Fatalf("refresh for fewer scopes after the removal: %d %v", st, body)
	}
	at, _ = e.claims(body["access_token"].(string))
	idt, _ = e.claims(body["id_token"].(string))
	if at["scope"] != "openid" || idt["email"] != nil {
		t.Fatalf("access token %v, ID token %v", at, idt)
	}
	rt = body["refresh_token"].(string)
	if got := e.storedScopes(rt); !slices.Equal(got, []string{"openid", "profile", "offline_access"}) {
		t.Fatalf("stored scopes after the removal = %v", got)
	}
	// The refresh token does not have the lost scope: the request ignores it before
	// the check against the refresh token.
	st, body = e.refreshAs(spaClient, rt, "openid email")
	if st != http.StatusOK || body["scope"] != "openid" {
		t.Fatalf("refresh for a lost scope that the refresh token does not have: %d %v", st, body)
	}
}

// TestRefreshWithoutNecessaryScopes removes from the client the scopes that are
// necessary for a token. Without openid, a refresh gives an access token without an ID token (OIDC
// Core, section 12.2). Without offline_access, the refresh token is not valid: the
// refresh gives invalid_grant and does not use the refresh token. This also applies
// when the client has no scope of the grant.
func TestRefreshWithoutNecessaryScopes(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("ada@example.com", "Ada Lovelace")
	tok := e.codeTokens(cookie, "openid profile offline_access")

	e.setScopes(spaClient, "profile", "email", "offline_access")
	st, body := e.refreshAs(spaClient, tok["refresh_token"].(string), "")
	if st != http.StatusOK || body["scope"] != "profile offline_access" || body["id_token"] != nil || body["refresh_token"] == nil {
		t.Fatalf("refresh without openid: %d %v", st, body)
	}
	rt := body["refresh_token"].(string)
	if got := e.storedScopes(rt); !slices.Equal(got, []string{"profile", "offline_access"}) {
		t.Fatalf("stored scopes without openid = %v", got)
	}

	for _, scopes := range [][]string{{"openid", "profile", "email"}, {"email"}} {
		e.setScopes(spaClient, scopes...)
		if st, body := e.refreshAs(spaClient, rt, ""); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
			t.Fatalf("refresh with the client scopes %v: %d %v", scopes, st, body)
		}
	}
	// The refused refreshes did not use the refresh token.
	e.setScopes(spaClient, "openid", "profile", "offline_access")
	if st, body := e.refreshAs(spaClient, rt, ""); st != http.StatusOK || body["scope"] != "profile offline_access" {
		t.Fatalf("refresh after the client gets the scopes again: %d %v", st, body)
	}
}

// TestCodeAppliesClientScopes issues codes and then removes scopes from the client.
// The exchange gives tokens only for the scopes that the client has at that time.
// Without offline_access or without the grant refresh_token, it gives no refresh
// token. If the client has none of the scopes of the code, it gives invalid_grant.
func TestCodeAppliesClientScopes(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("ada@example.com", "Ada Lovelace")
	exchange := func(code, verifier string) (int, map[string]any) {
		t.Helper()
		return e.post("/oauth2/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect},
			"client_id": {spaClient}, "code_verifier": {verifier},
		}, "", "")
	}
	all := []string{"openid", "profile", "email", "offline_access"}

	verifier, challenge := pkce()
	code := e.authorize(cookie, "openid profile email offline_access", challenge)
	e.setScopes(spaClient, "openid", "profile", "offline_access")
	st, body := exchange(code, verifier)
	if st != http.StatusOK || body["scope"] != "openid profile offline_access" || body["id_token"] == nil {
		t.Fatalf("code after the removal: %d %v", st, body)
	}
	at, _ := e.claims(body["access_token"].(string))
	idt, _ := e.claims(body["id_token"].(string))
	if at["scope"] != "openid profile offline_access" || idt["email"] != nil || idt["name"] != "Ada Lovelace" {
		t.Fatalf("access token %v, ID token %v", at, idt)
	}
	if got := e.storedScopes(body["refresh_token"].(string)); !slices.Equal(got, []string{"openid", "profile", "offline_access"}) {
		t.Fatalf("stored scopes of the code = %v", got)
	}

	// Without offline_access: no refresh token.
	e.setScopes(spaClient, all...)
	code = e.authorize(cookie, "openid offline_access", challenge)
	e.setScopes(spaClient, "openid", "profile", "email")
	if st, body := exchange(code, verifier); st != http.StatusOK || body["scope"] != "openid" || body["refresh_token"] != nil {
		t.Fatalf("code without offline_access: %d %v", st, body)
	}
	// Without the grant refresh_token: no refresh token.
	e.setScopes(spaClient, all...)
	code = e.authorize(cookie, "openid offline_access", challenge)
	e.setClient(spaClient, func(c *store.Client) { c.GrantTypes = []string{"authorization_code"} })
	if st, body := exchange(code, verifier); st != http.StatusOK || body["scope"] != "openid" || body["refresh_token"] != nil {
		t.Fatalf("code without the grant refresh_token: %d %v", st, body)
	}
	// The client has none of the scopes of the code.
	e.setClient(spaClient, func(c *store.Client) { c.GrantTypes = []string{"authorization_code", "refresh_token"} })
	code = e.authorize(cookie, "profile email", challenge)
	e.setScopes(spaClient, "openid", "offline_access")
	if st, body := exchange(code, verifier); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("code without a remaining scope: %d %v", st, body)
	}
}

// TestUserinfoAppliesClientScopes removes scopes from a client after the issue of
// an access token. The userinfo endpoint then gives only the claims of the scopes
// that the client has at that time. Without openid, it gives insufficient_scope. A token
// of a deleted client gives invalid_token.
func TestUserinfoAppliesClientScopes(t *testing.T) {
	e := newEnv(t)
	ident, _, cookie := e.signIn("ada@example.com", "Ada Lovelace")
	tok := e.codeTokens(cookie, "openid profile email offline_access")
	accessToken := tok["access_token"].(string)

	e.setScopes(spaClient, "openid", "profile", "offline_access")
	st, ui := e.userinfoAs(accessToken)
	if st != http.StatusOK || ui["sub"] != ident.ID || ui["email"] != nil || ui["name"] != "Ada Lovelace" {
		t.Fatalf("userinfo after the removal of email: %d %v", st, ui)
	}
	e.setScopes(spaClient, "profile", "email", "offline_access")
	resp := e.get("/oauth2/userinfo", "", http.Header{"Authorization": {"Bearer " + accessToken}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `error="insufficient_scope"`) {
		t.Fatalf("userinfo after the removal of openid: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	// A token of a deleted client is refused.
	e.setScopes(spaClient, "openid", "profile", "email", "offline_access")
	if err := e.s.Q().DeleteClient(e.ctx, e.ten.ID, spaClient); err != nil {
		t.Fatal(err)
	}
	if st, ui := e.userinfoAs(accessToken); st != http.StatusUnauthorized {
		t.Fatalf("userinfo after the deletion of the client: %d %v", st, ui)
	}
}

// TestThirdPartyConsentWithLostScope gives a consent for a client without the
// first-party flag, and then removes a scope of the consent from the client. The
// refresh and the userinfo endpoint apply the scopes that the client has at that
// time, and examine the consent for these scopes. Thus a scope of the consent that
// the client lost gives nothing. A narrower consent for the remaining scopes is
// sufficient.
func TestThirdPartyConsentWithLostScope(t *testing.T) {
	e := newEnv(t)
	e.addThirdParty()
	ident, _, cookie := e.signIn("ada@example.com", "Ada Lovelace")
	verifier, challenge := pkce()
	e.grantConsent(ident.ID, "1", "openid", "email", "offline_access")
	tokens := func() map[string]any {
		t.Helper()
		code := e.thirdAuthorize(cookie, "openid email offline_access", challenge, nil).Query().Get("code")
		st, tok := e.thirdToken(code, verifier)
		if st != http.StatusOK || tok["scope"] != "openid email offline_access" || tok["refresh_token"] == nil {
			t.Fatalf("token: %d %v", st, tok)
		}
		return tok
	}

	// The consent contains email. The client does not have it.
	tok := tokens()
	e.setScopes(thirdClient, "openid", "offline_access")
	if st, body := e.refreshAs(thirdClient, tok["refresh_token"].(string), ""); st != http.StatusOK || body["scope"] != "openid offline_access" {
		t.Fatalf("refresh after the removal: %d %v", st, body)
	}
	if st, ui := e.userinfoAs(tok["access_token"].(string)); st != http.StatusOK || ui["email"] != nil {
		t.Fatalf("userinfo after the removal: %d %v", st, ui)
	}

	// A consent of a new policy version without email. The code and the tokens from
	// before the removal keep only scopes that are in the consent.
	e.setScopes(thirdClient, "openid", "email", "offline_access")
	tok = tokens()
	code := e.thirdAuthorize(cookie, "openid email offline_access", challenge, nil).Query().Get("code")
	e.setScopes(thirdClient, "openid", "offline_access")
	e.grantConsent(ident.ID, "2", "openid", "offline_access")
	if st, body := e.thirdToken(code, verifier); st != http.StatusOK || body["scope"] != "openid offline_access" {
		t.Fatalf("code with a narrower consent: %d %v", st, body)
	}
	if st, body := e.refreshAs(thirdClient, tok["refresh_token"].(string), ""); st != http.StatusOK || body["scope"] != "openid offline_access" {
		t.Fatalf("refresh with a narrower consent: %d %v", st, body)
	}
	if st, ui := e.userinfoAs(tok["access_token"].(string)); st != http.StatusOK || ui["email"] != nil {
		t.Fatalf("userinfo with a narrower consent: %d %v", st, ui)
	}
}
