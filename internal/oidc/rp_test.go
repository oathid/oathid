package oidc_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/oathid/oathid/internal/session"
)

// TestRelyingPartyLibrary runs the code flow with the relying party of
// zitadel/oidc: discovery, authorize with PKCE, code exchange with the check of
// the ID token, userinfo and refresh.
func TestRelyingPartyLibrary(t *testing.T) {
	e := newEnv(t)
	ident, _, cookie := e.signIn("rp@example.com", "Relying Party")
	party, err := rp.NewRelyingPartyOIDC(e.ctx, e.ten.Issuer, spaClient, "", spaRedirect,
		[]string{"openid", "email", "profile", "offline_access"})
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	verifier, challenge := pkce()
	authURL := rp.AuthURL("state-rp", party, rp.WithCodeChallenge(challenge))
	req, _ := http.NewRequest(http.MethodGet, authURL, nil)
	req.AddCookie(&http.Cookie{Name: "oathid_session", Value: cookie})
	resp, err := e.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound || loc.Query().Get("code") == "" {
		t.Fatalf("authorize: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	tokens, err := rp.CodeExchange[*zoidc.IDTokenClaims](e.ctx, loc.Query().Get("code"), party, rp.WithCodeVerifier(verifier))
	if err != nil {
		t.Fatalf("code exchange: %v", err)
	}
	if tokens.IDTokenClaims.Subject != ident.ID || tokens.IDTokenClaims.Email != "rp@example.com" {
		t.Fatalf("ID token claims = %+v", tokens.IDTokenClaims)
	}
	info, err := rp.Userinfo[*zoidc.UserInfo](e.ctx, tokens.AccessToken, tokens.TokenType, ident.ID, party)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	if info.Email != "rp@example.com" || info.Name != "Relying Party" {
		t.Fatalf("userinfo = %+v", info)
	}
	next, err := rp.RefreshTokens[*zoidc.IDTokenClaims](e.ctx, party, tokens.RefreshToken, "", "")
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if next.RefreshToken == "" || next.RefreshToken == tokens.RefreshToken || next.IDTokenClaims.Subject != ident.ID {
		t.Fatalf("refresh tokens = %+v", next)
	}
}

// TestRelyingPartyLogout sends the end session request of the relying party of
// zitadel/oidc to the provider and the flow engine. It examines three cases:
//
//  1. Without id_token_hint: a logout flow, then the confirmation through the Flow API
//  2. A hint that is not valid
//  3. A valid hint
//
// The relying party sends the request with an HTTP client that has the cookies of the
// browser.
func TestRelyingPartyLogout(t *testing.T) {
	e := newFlowEnv(t)
	srvURL, _ := url.Parse(e.srv.URL)
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	party, err := rp.NewRelyingPartyOIDC(e.ctx, e.ten.Issuer, spaClient, "", spaRedirect, rpScopes, rp.WithHTTPClient(browser))
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	// signIn makes a session, puts its cookie in the browser and returns the session
	// and the tokens of the relying party.
	signIn := func(email string) (string, *zoidc.Tokens[*zoidc.IDTokenClaims]) {
		_, sess, cookie := e.signIn(email, "Logout")
		jar.SetCookies(srvURL, []*http.Cookie{{Name: session.CookieBase, Value: cookie, Path: "/"}})
		return sess.ID, e.rpCodeTokens(party, cookie)
	}

	// 1. Without id_token_hint: the browser goes to the logout screen of the UI, and the
	// session stays until the person confirms the sign-out.
	sid, _ := signIn("one@example.com")
	loc, err := rp.EndSession(e.ctx, party, "", spaPostLogout, "bye-1", "", nil)
	if err != nil || loc == nil || !strings.HasPrefix(loc.String(), uiURL+"/logout?flow=flw_") {
		t.Fatalf("end session without hint: %v %v", loc, err)
	}
	if !e.sessionActive(sid) {
		t.Fatal("end session without hint ended the session")
	}
	flowID := loc.Query().Get("flow")
	resp, err := browser.Get(e.srv.URL + "/v1/flows/" + flowID)
	if err != nil {
		t.Fatal(err)
	}
	f := readJSON(t, resp)
	if resp.StatusCode != http.StatusOK || f["type"] != "logout" {
		t.Fatalf("logout flow: %d %v", resp.StatusCode, f)
	}
	body, _ := json.Marshal(map[string]any{"step": "logout", "values": map[string]any{"action": "logout"}})
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/v1/flows/"+flowID+"/submit", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-OathID-CSRF", f["csrf_token"].(string))
	if resp, err = browser.Do(req); err != nil {
		t.Fatal(err)
	}
	f = readJSON(t, resp)
	res, _ := f["result"].(map[string]any)
	if resp.StatusCode != http.StatusOK || res["type"] != "signed_out" || res["redirect_to"] != spaPostLogout+"?state=bye-1" {
		t.Fatalf("logout submit: %d %v", resp.StatusCode, f)
	}
	if e.sessionActive(sid) {
		t.Fatal("the confirmed sign-out did not end the session")
	}

	// 2. A hint with a changed signature: an error, and the session stays.
	sid, tokens := signIn("two@example.com")
	if loc, err := rp.EndSession(e.ctx, party, changeSignature(tokens.IDToken), spaPostLogout, "bye-2", "", nil); err == nil ||
		!strings.Contains(err.Error(), "400") {
		t.Fatalf("end session with a changed hint: %v %v", loc, err)
	}
	if !e.sessionActive(sid) {
		t.Fatal("a hint that is not valid ended the session")
	}

	// 3. A valid hint ends the session and redirects to the registered URI with the
	// state.
	loc, err = rp.EndSession(e.ctx, party, tokens.IDToken, spaPostLogout, "bye-3", "", nil)
	if err != nil || loc == nil || loc.String() != spaPostLogout+"?state=bye-3" {
		t.Fatalf("end session with a valid hint: %v %v", loc, err)
	}
	if e.sessionActive(sid) {
		t.Fatal("a valid hint did not end the session")
	}
	// A URI that the client did not register is not used.
	sid, tokens = signIn("three@example.com")
	loc, err = rp.EndSession(e.ctx, party, tokens.IDToken, "https://evil.example/", "bye-4", "", nil)
	if err != nil || loc != nil || e.sessionActive(sid) {
		t.Fatalf("end session with an unregistered URI: %v %v", loc, err)
	}
}
