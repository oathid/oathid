package oidc_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// postAuthorize sends an authorization request with POST and a form body.
func (e *env) postAuthorize(query string, form url.Values, contentType string) *http.Response {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/oauth2/authorize"+query, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", contentType)
	resp, err := e.http.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// TestAuthorizePost makes sure that the authorization endpoint accepts POST with
// a form body, as OpenID Connect Core 1.0, section 3.1.2.1 requires. The POST
// gives a 303 redirect to the same request with GET. A browser sends the session
// cookie (SameSite=Lax) with that GET, also after a POST from a different site.
func TestAuthorizePost(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("post-authorize@example.com", "Pat")
	verifier, challenge := pkce()
	form := url.Values{
		"response_type": {"code"}, "client_id": {spaClient}, "redirect_uri": {spaRedirect}, "scope": {"openid"},
		"state": {"st-post"}, "nonce": {"n-post"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}

	// The POST, without cookies: a 303 redirect to the GET of the same request.
	resp := e.postAuthorize("", form, "application/x-www-form-urlencoded")
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc.String(), e.ten.Issuer+"/oauth2/authorize?") {
		t.Fatalf("POST: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	for k := range form {
		if loc.Query().Get(k) != form.Get(k) {
			t.Fatalf("the redirect has %s = %q, want %q", k, loc.Query().Get(k), form.Get(k))
		}
	}

	// The GET with the session cookie gives a code, and the code works.
	r2 := e.get(strings.TrimPrefix(loc.String(), e.ten.Issuer), cookie, nil)
	r2.Body.Close()
	cb, err := url.Parse(r2.Header.Get("Location"))
	if err != nil || r2.StatusCode != http.StatusFound || !strings.HasPrefix(cb.String(), spaRedirect+"?") ||
		cb.Query().Get("state") != "st-post" || cb.Query().Get("code") == "" {
		t.Fatalf("GET after the POST: %d %s", r2.StatusCode, r2.Header.Get("Location"))
	}
	status, body := e.post("/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {cb.Query().Get("code")}, "redirect_uri": {spaRedirect},
		"client_id": {spaClient}, "code_verifier": {verifier},
	}, "", "")
	if status != http.StatusOK || body["id_token"] == nil {
		t.Fatalf("token: %d %v", status, body)
	}
	if idt, _ := e.claims(body["id_token"].(string)); idt["nonce"] != "n-post" {
		t.Fatalf("ID token nonce = %v", idt["nonce"])
	}

	// A body that is not a form, a parameter two times and parameters in the
	// query give a problem, without a redirect.
	dup := url.Values{}
	for k, v := range form {
		dup[k] = v
	}
	dup["state"] = []string{"a", "b"}
	long := url.Values{}
	for k, v := range form {
		long[k] = v
	}
	for i := range 3 {
		long.Set(fmt.Sprintf("extra%d", i), strings.Repeat("x", 4000))
	}
	for name, c := range map[string]struct {
		query, contentType string
		form               url.Values
	}{
		"JSON body":                     {"", "application/json", form},
		"a parameter two times":         {"", "application/x-www-form-urlencoded", dup},
		"parameters in the query too":   {"?client_id=" + spaClient, "application/x-www-form-urlencoded", form},
		"parameters too long for a URL": {"", "application/x-www-form-urlencoded", long},
	} {
		resp := e.postAuthorize(c.query, c.form, c.contentType)
		if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
			t.Errorf("%s: %d %s", name, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}
