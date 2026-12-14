package oidc_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/oathid/oathid/internal/device"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// endSession sends a GET or a POST request to the end session endpoint, with the
// session cookie if cookie is set.
func (e *env) endSession(method string, params url.Values, cookie string) *http.Response {
	e.t.Helper()
	var req *http.Request
	if method == http.MethodPost {
		req, _ = http.NewRequest(method, e.srv.URL+"/oauth2/end_session", strings.NewReader(params.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req, _ = http.NewRequest(method, e.srv.URL+"/oauth2/end_session?"+params.Encode(), nil)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: session.CookieBase, Value: cookie})
	}
	resp, err := e.http.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp
}

// sessionActive tells if the session is active.
func (e *env) sessionActive(sid string) bool {
	e.t.Helper()
	s, err := e.s.Q().GetSession(e.ctx, e.ten.ID, sid)
	if err != nil {
		e.t.Fatal(err)
	}
	return s.Active(time.Now())
}

// clearsCookie tells if the response removes the session cookie.
func clearsCookie(resp *http.Response) bool {
	for _, c := range resp.Cookies() {
		if c.Name == session.CookieBase && c.MaxAge < 0 {
			return true
		}
	}
	return false
}

// sign signs claims as an ID token with the RS256 key of a tenant.
func (e *env) sign(tenantID string, claims map[string]any) string {
	e.t.Helper()
	tok, err := e.km.Sign(e.ctx, tenantID, jose.RS256, "JWT", claims)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// otherTenant makes a second tenant with its own keys.
func (e *env) otherTenant() *store.Tenant {
	e.t.Helper()
	host := "other.example"
	o := &store.Tenant{Slug: "other", Name: "Other", Domain: &host, Issuer: "https://other.example", UIURL: uiURL}
	if err := e.s.Tx(e.ctx, func(q *store.Q) error { return tenant.Create(e.ctx, q, e.km, o) }); err != nil {
		e.t.Fatal(err)
	}
	return o
}

// changeSignature returns the JWT with one changed character in the signature.
func changeSignature(token string) string {
	parts := strings.Split(token, ".")
	sig := []byte(parts[2])
	i := len(sig) / 2
	if sig[i] == 'A' {
		sig[i] = 'B'
	} else {
		sig[i] = 'A'
	}
	return parts[0] + "." + parts[1] + "." + string(sig)
}

// TestEndSessionWithoutHint: a request without id_token_hint does not end the
// session. It starts a logout flow and sends the browser to the UI. This is the
// logout CSRF of release 0.1: a different site sends the browser to this URL.
func TestEndSessionWithoutHint(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("csrf@example.com", "Cs")
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		e.flows.logout = nil
		resp := e.endSession(method, url.Values{
			"client_id": {spaClient}, "post_logout_redirect_uri": {spaPostLogout}, "state": {"bye"}, "ui_locales": {"fr"},
		}, cookie)
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != uiURL+"/logout?flow=flw_logout" {
			t.Fatalf("%s: %d %s", method, resp.StatusCode, resp.Header.Get("Location"))
		}
		if clearsCookie(resp) {
			t.Fatalf("%s: the response removes the session cookie", method)
		}
		if !e.sessionActive(sess.ID) {
			t.Fatalf("%s: a request without id_token_hint ended the session", method)
		}
		got := e.flows.logout
		if got == nil || e.flows.logoutClient != spaClient || got.PostLogoutRedirectURI != spaPostLogout ||
			got.State != "bye" || got.UILocales != "fr" {
			t.Fatalf("%s: logout flow %+v client %q", method, got, e.flows.logoutClient)
		}
	}

	// No parameters, and an unknown client: a flow without a client.
	for _, q := range []url.Values{{}, {"client_id": {"cli_unknown"}}} {
		e.flows.logoutClient = "x"
		resp := e.endSession(http.MethodGet, q, cookie)
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != uiURL+"/logout?flow=flw_logout" ||
			e.flows.logoutClient != "" {
			t.Fatalf("%v: %d %s client %q", q, resp.StatusCode, resp.Header.Get("Location"), e.flows.logoutClient)
		}
	}
	if !e.sessionActive(sess.ID) {
		t.Fatal("a request without id_token_hint ended the session")
	}

	// A parameter two times and a state that is too long are errors. They start no
	// flow.
	e.flows.logout = nil
	for _, path := range []string{"/oauth2/end_session?state=a&state=b", "/oauth2/end_session?state=" + strings.Repeat("s", 1025)} {
		resp := e.get(path, cookie, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || e.flows.logout != nil {
			t.Fatalf("%.60s: %d", path, resp.StatusCode)
		}
	}
	if !e.sessionActive(sess.ID) {
		t.Fatal("a request without id_token_hint ended the session")
	}
}

// TestEndSessionRefusesBadHint: a hint that is not a valid ID token of the tenant
// gets an error, and the session stays.
func TestEndSessionRefusesBadHint(t *testing.T) {
	e := newEnv(t)
	ident, sess, cookie := e.signIn("bad@example.com", "Ba")
	tok := e.codeTokens(cookie, "openid")
	idToken := tok["id_token"].(string)
	other := e.otherTenant()
	claims := func(iss string) map[string]any {
		return map[string]any{"iss": iss, "sub": ident.ID, "aud": spaClient, "sid": sess.ID,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	}
	e.addClient(&store.Client{ID: "cli_other_app", Name: "Other app", FirstParty: true, RedirectURIs: []string{spaRedirect},
		PostLogoutRedirectURIs: []string{spaPostLogout}, GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
		TokenEndpointAuthMethod: "none", IDTokenAlg: "RS256"})
	for name, q := range map[string]url.Values{
		"ID token of a different tenant":          {"id_token_hint": {e.sign(other.ID, claims(other.Issuer))}},
		"different tenant with the issuer":        {"id_token_hint": {e.sign(other.ID, claims(e.ten.Issuer))}},
		"changed signature":                       {"id_token_hint": {changeSignature(idToken)}},
		"access token":                            {"id_token_hint": {tok["access_token"].(string)}},
		"ID token for the issuer as the audience": {"id_token_hint": {e.sign(e.ten.ID, map[string]any{"iss": e.ten.Issuer, "sub": ident.ID, "aud": e.ten.Issuer})}},
		"not a JWT":                               {"id_token_hint": {"not-a-token"}},
		"client_id of a different client":         {"id_token_hint": {idToken}, "client_id": {"cli_other_app"}},
	} {
		q.Set("post_logout_redirect_uri", spaPostLogout)
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			resp := e.endSession(method, q, cookie)
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" || clearsCookie(resp) {
				t.Fatalf("%s %s: %d %s %v", name, method, resp.StatusCode, resp.Header.Get("Location"), resp.Cookies())
			}
			if !e.sessionActive(sess.ID) {
				t.Fatalf("%s %s: the session ended", name, method)
			}
		}
	}
}

// TestEndSessionWithHint: a valid hint ends the session. The endpoint redirects only
// to a post-logout redirect URI that the client of the hint registered.
func TestEndSessionWithHint(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("di@example.com", "Di")
	idToken := e.codeTokens(cookie, "openid")["id_token"].(string)
	// A known device: the sign-out keeps its cookie.
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/oauth2/end_session?"+url.Values{
		"id_token_hint": {idToken}, "post_logout_redirect_uri": {spaPostLogout}, "state": {"bye"}, "client_id": {spaClient},
	}.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: session.CookieBase, Value: cookie})
	req.AddCookie(&http.Cookie{Name: device.CookieBase, Value: "dev_x.secret"})
	resp, err := e.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != spaPostLogout+"?state=bye" {
		t.Fatalf("end_session: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !clearsCookie(resp) {
		t.Fatal("the session cookie is not cleared")
	}
	for _, c := range resp.Cookies() {
		if c.Name == device.CookieBase {
			t.Fatalf("the sign-out changed the device cookie: %v", c)
		}
	}
	got, _ := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if got.RevokedAt == nil || *got.RevokeCause != session.CauseSignOut {
		t.Fatalf("session = %+v", got)
	}

	// A post-logout redirect URI that the client did not register: the session ends,
	// and the response is not a redirect.
	_, sess2, cookie2 := e.signIn("ev@example.com", "Ev")
	idToken2 := e.codeTokens(cookie2, "openid")["id_token"].(string)
	resp = e.endSession(http.MethodGet, url.Values{
		"id_token_hint": {idToken2}, "post_logout_redirect_uri": {"https://evil.example/"}, "state": {"bye"},
	}, cookie2)
	if b := readJSON(t, resp); resp.StatusCode != http.StatusOK || resp.Header.Get("Location") != "" || b["signed_out"] != true {
		t.Fatalf("unregistered URI: %d %s %v", resp.StatusCode, resp.Header.Get("Location"), b)
	}
	if e.sessionActive(sess2.ID) {
		t.Fatal("unregistered URI: the session stays")
	}

	// The client of the hint does not exist (an administrator deleted it): the session
	// ends without a redirect.
	ident3, sess3, cookie3 := e.signIn("gone@example.com", "Go")
	gone := e.sign(e.ten.ID, map[string]any{"iss": e.ten.Issuer, "sub": ident3.ID, "aud": "cli_gone", "sid": sess3.ID})
	resp = e.endSession(http.MethodGet, url.Values{
		"id_token_hint": {gone}, "post_logout_redirect_uri": {spaPostLogout}, "state": {"bye"},
	}, cookie3)
	if b := readJSON(t, resp); resp.StatusCode != http.StatusOK || resp.Header.Get("Location") != "" || b["signed_out"] != true {
		t.Fatalf("deleted client: %d %s %v", resp.StatusCode, resp.Header.Get("Location"), b)
	}
	if e.sessionActive(sess3.ID) {
		t.Fatal("deleted client: the session stays")
	}
}

// TestEndSessionHintSessions: the endpoint ends the session of the hint (sid) also
// without a cookie, and accepts an expired ID token. A session cookie of the same
// identity also ends. A session cookie of a different identity stays.
func TestEndSessionHintSessions(t *testing.T) {
	e := newEnv(t)
	ident, sessA, _ := e.signIn("fay@example.com", "Fay")
	var sessB *store.Session
	var cookieB string
	if err := e.s.Tx(e.ctx, func(q *store.Q) error {
		var err error
		sessB, cookieB, err = e.sessions.Create(e.ctx, q, e.ten, session.CreateParams{IdentityID: ident.ID, AMR: []string{"otp"}, ACR: session.AAL1})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, sessOther, cookieOther := e.signIn("gus@example.com", "Gus")
	expired := e.sign(e.ten.ID, map[string]any{"iss": e.ten.Issuer, "sub": ident.ID, "aud": spaClient, "sid": sessA.ID,
		"iat": time.Now().Add(-2 * time.Hour).Unix(), "exp": time.Now().Add(-time.Hour).Unix()})

	// The cookie of a different identity: only the session of the hint ends.
	resp := e.endSession(http.MethodGet, url.Values{"id_token_hint": {expired}}, cookieOther)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || clearsCookie(resp) {
		t.Fatalf("cookie of a different identity: %d %v", resp.StatusCode, resp.Cookies())
	}
	if e.sessionActive(sessA.ID) || !e.sessionActive(sessOther.ID) || !e.sessionActive(sessB.ID) {
		t.Fatal("cookie of a different identity: wrong sessions ended")
	}

	// The cookie of a different session of the same identity also ends.
	resp = e.endSession(http.MethodGet, url.Values{"id_token_hint": {expired}}, cookieB)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !clearsCookie(resp) || e.sessionActive(sessB.ID) {
		t.Fatalf("cookie of the same identity: %d", resp.StatusCode)
	}
	evs, _, err := e.s.Q().ListAuditEvents(e.ctx, e.ten.ID, store.AuditFilter{Action: "session.revoked"}, store.Page{Limit: 10})
	if err != nil || len(evs) != 2 {
		t.Fatalf("audit events %d %v", len(evs), err)
	}
	for _, ev := range evs {
		if ev.ActorType != "identity" || ev.ActorID == nil || *ev.ActorID != ident.ID {
			t.Fatalf("audit event %+v", ev)
		}
	}
}
