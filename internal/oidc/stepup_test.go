package oidc_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/oathid/oathid/internal/session"
)

// authorizeWith sends an authorize request of the SPA client with the extra
// parameters and the session cookie. It returns the Location header.
func (e *env) authorizeWith(cookie, challenge string, extra url.Values) *url.URL {
	e.t.Helper()
	q := url.Values{
		"response_type": {"code"}, "client_id": {spaClient}, "redirect_uri": {spaRedirect}, "scope": {"openid"},
		"state": {"st1"}, "nonce": {"n1"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	for k, v := range extra {
		q[k] = v
	}
	resp := e.get("/oauth2/authorize?"+q.Encode(), cookie, nil)
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil {
		e.t.Fatalf("authorize: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	return loc
}

// TestAuthorizeStepUp: the authorize endpoint starts a step_up flow for a session
// that does not satisfy acr_values, max_age or prompt=login. It ignores the
// acr_values that it does not know.
func TestAuthorizeStepUp(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("ada@example.com", "Ada")
	_, challenge := pkce()
	setSession := func(set string) {
		t.Helper()
		if _, err := e.s.Pool().Exec(e.ctx, `UPDATE sessions SET `+set+` WHERE id = $1`, sess.ID); err != nil {
			t.Fatal(err)
		}
	}
	type want int
	const (
		code want = iota
		stepUp
		loginRequired
	)
	check := func(name string, cookie string, extra url.Values, w want) *url.URL {
		t.Helper()
		e.flows.returnTo, e.flows.session = "", ""
		loc := e.authorizeWith(cookie, challenge, extra)
		switch w {
		case code:
			if loc.Query().Get("code") == "" || e.flows.returnTo != "" {
				t.Errorf("%s: location %s, want a code", name, loc)
			}
		case stepUp:
			if loc.String() != uiURL+"/step-up?flow=flw_stepup" || e.flows.session != sess.ID {
				t.Errorf("%s: location %s, want the step_up flow of the session", name, loc)
			}
		case loginRequired:
			if loc.Query().Get("error") != "login_required" || loc.Query().Get("state") != "st1" {
				t.Errorf("%s: location %s, want login_required", name, loc)
			}
		}
		return loc
	}

	// The session has AAL1 (an email code).
	check("aal2", cookie, url.Values{"acr_values": {session.AAL2}}, stepUp)
	back, _ := url.Parse(e.flows.returnTo)
	if back.Query().Get("acr_values") != session.AAL2 || back.Query().Get("client_id") != spaClient {
		t.Errorf("return URL %s, want the acr_values", e.flows.returnTo)
	}
	check("unknown, then aal2", cookie, url.Values{"acr_values": {"urn:example:gold " + session.AAL2}}, stepUp)
	check("aal1, then aal2", cookie, url.Values{"acr_values": {session.AAL1 + " " + session.AAL2}}, code)
	check("aal2, then aal1", cookie, url.Values{"acr_values": {session.AAL2 + " " + session.AAL1}}, stepUp)
	// The first value that the person can get applies. If the person cannot get
	// AAL2, the session satisfies the next value AAL1. If the person can get no
	// value, the step_up flow shows that.
	e.flows.unreachable = map[string]bool{session.AAL2: true}
	check("aal2 out of reach, then aal1", cookie, url.Values{"acr_values": {session.AAL2 + " " + session.AAL1}}, code)
	check("aal2 out of reach", cookie, url.Values{"acr_values": {session.AAL2}}, stepUp)
	e.flows.unreachable = nil
	check("unknown values only", cookie, url.Values{"acr_values": {"1 2"}}, code)
	check("max_age with a recent sign-in", cookie, url.Values{"max_age": {"3600"}}, code)
	check("very large max_age", cookie, url.Values{"max_age": {"99999999999999"}}, code)
	check("prompt=login", cookie, url.Values{"prompt": {"login"}}, stepUp)
	check("prompt=none and aal2", cookie, url.Values{"prompt": {"none"}, "acr_values": {session.AAL2}}, loginRequired)

	setSession(`authenticated_at = now() - interval '2 hours'`)
	check("max_age older than the sign-in", cookie, url.Values{"max_age": {"3600"}}, stepUp)
	check("prompt=none and max_age", cookie, url.Values{"prompt": {"none"}, "max_age": {"3600"}}, loginRequired)

	setSession(`acr = 'urn:oathid:aal2', authenticated_at = now()`)
	check("aal2 session", cookie, url.Values{"acr_values": {session.AAL2}}, code)

	// Without a session: a sign_in flow with the acr_values in the return URL.
	e.flows.returnTo = ""
	loc := e.authorizeWith("", challenge, url.Values{"acr_values": {session.AAL2}})
	back, _ = url.Parse(e.flows.returnTo)
	if loc.String() != uiURL+"/sign-in?flow=flw_test" || back.Query().Get("acr_values") != session.AAL2 || e.flows.session != "" {
		t.Errorf("without a session: location %s, return URL %s", loc, e.flows.returnTo)
	}
}

// TestIDTokenACRWhenRequested: an ID token has the acr claim when the client asks for
// acr values, also for values that OathID does not know (the OpenID conformance
// module for acr_values sends "1 2"). The discovery document gives the known values.
func TestIDTokenACRWhenRequested(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("ada@example.com", "Ada")
	for _, values := range []string{"1 2", session.AAL1} {
		verifier, challenge := pkce()
		loc := e.authorizeWith(cookie, challenge, url.Values{"acr_values": {values}})
		status, body := e.post("/oauth2/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {spaRedirect},
			"client_id": {spaClient}, "code_verifier": {verifier},
		}, "", "")
		if status != http.StatusOK {
			t.Fatalf("acr_values %q: token: %d %v", values, status, body)
		}
		idt, _ := e.claims(body["id_token"].(string))
		if idt["acr"] != session.AAL1 {
			t.Errorf("acr_values %q: ID token acr = %v, want %s", values, idt["acr"], session.AAL1)
		}
	}

	resp := e.get("/.well-known/openid-configuration", "", nil)
	d := readJSON(t, resp)
	got, _ := json.Marshal(d["acr_values_supported"])
	if string(got) != `["urn:oathid:aal1","urn:oathid:aal2"]` {
		t.Errorf("acr_values_supported = %s", got)
	}
	claims, _ := json.Marshal(d["claims_supported"])
	var list []string
	_ = json.Unmarshal(claims, &list)
	acr, amr := false, false
	for _, c := range list {
		acr, amr = acr || c == "acr", amr || c == "amr"
	}
	if !acr || !amr {
		t.Errorf("claims_supported = %s, want acr and amr", claims)
	}
}

// TestStepUpBeforeConsent: a client without the first-party flag and a session that
// does not satisfy acr_values: the step_up flow comes first. When the browser comes
// back with the new level, the consent step follows.
func TestStepUpBeforeConsent(t *testing.T) {
	e := newEnv(t)
	e.addThirdParty()
	_, sess, cookie := e.signIn("ada@example.com", "Ada")
	_, challenge := pkce()
	aal2 := url.Values{"acr_values": {session.AAL2}}
	if loc := e.thirdAuthorize(cookie, "openid", challenge, aal2); loc.String() != uiURL+"/step-up?flow=flw_stepup" || e.flows.consent != nil {
		t.Fatalf("session at AAL1: location %s", loc)
	}
	if _, err := e.s.Pool().Exec(e.ctx, `UPDATE sessions SET acr = $2 WHERE id = $1`, sess.ID, session.AAL2); err != nil {
		t.Fatal(err)
	}
	if loc := e.thirdAuthorize(cookie, "openid", challenge, aal2); loc.String() != uiURL+"/sign-in?flow=flw_consent" || e.flows.consent == nil {
		t.Fatalf("session at AAL2 without a consent: location %s", loc)
	}
}
