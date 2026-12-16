package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestPublicClientChangeRevokesTokensEndToEnd: a change of a confidential client to
// a public client revokes its refresh tokens and removes its codes. The client then
// cannot use them with client_id only.
func TestPublicClientChangeRevokesTokensEndToEnd(t *testing.T) {
	e := newE2E(t)
	e.signIn("revoke@example.com") // The session of the browser.
	const redirect = "https://app.example.com/cb"
	var c struct {
		ID     string `json:"id"`
		Secret string `json:"client_secret"`
	}
	clients := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/clients"
	auth := map[string]string{"Authorization": "Bearer " + devKey}
	if st := e.jsonDo("POST", clients, map[string]any{
		"name": "Backend", "first_party": true, "token_endpoint_auth_method": "client_secret_basic",
		"redirect_uris": []string{redirect}, "scopes": []string{"openid", "offline_access"},
	}, auth, &c); st != http.StatusCreated || c.Secret == "" {
		t.Fatalf("create the client: %d %+v", st, c)
	}
	verifier, challenge := pkce()
	code := func() string {
		t.Helper()
		q := url.Values{
			"client_id": {c.ID}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"openid offline_access"},
			"state": {"st"}, "nonce": {"n"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
		}
		resp, body := e.do("GET", e.pub.URL+"/oauth2/authorize?"+q.Encode(), nil, nil)
		loc, err := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != http.StatusFound || err != nil || !strings.HasPrefix(loc.String(), redirect) || loc.Query().Get("code") == "" {
			t.Fatalf("authorize: %d %s %s", resp.StatusCode, resp.Header.Get("Location"), body)
		}
		return loc.Query().Get("code")
	}
	// token sends a token request. With secret, it uses client_secret_basic. Without
	// secret, it sends client_id only, as a public client does.
	token := func(form url.Values, secret string) (int, map[string]any) {
		t.Helper()
		hdr := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
		if secret != "" {
			hdr["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(c.ID)+":"+url.QueryEscape(secret)))
		} else {
			form.Set("client_id", c.ID)
		}
		resp, body := e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader(form.Encode()), hdr)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		return resp.StatusCode, m
	}

	st, tok := token(url.Values{"grant_type": {"authorization_code"}, "code": {code()}, "redirect_uri": {redirect},
		"code_verifier": {verifier}}, c.Secret)
	rt, _ := tok["refresh_token"].(string)
	if st != http.StatusOK || rt == "" {
		t.Fatalf("code exchange: %d %v", st, tok)
	}
	pending := code() // A code that the client did not exchange.

	hdr := map[string]string{"Authorization": "Bearer " + devKey, "If-Match": `"v1"`}
	var patched map[string]any
	if st := e.jsonDo("PATCH", clients+"/"+c.ID, map[string]any{"token_endpoint_auth_method": "none"}, hdr, &patched); st != http.StatusOK {
		t.Fatalf("PATCH to none: %d %v", st, patched)
	}
	if st, body := token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, ""); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("the refresh token after the change to none: %d %v", st, body)
	}
	if st, body := token(url.Values{"grant_type": {"authorization_code"}, "code": {pending}, "redirect_uri": {redirect},
		"code_verifier": {verifier}}, ""); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("the code after the change to none: %d %v", st, body)
	}
	// A new authorization of the public client works.
	if st, body := token(url.Values{"grant_type": {"authorization_code"}, "code": {code()}, "redirect_uri": {redirect},
		"code_verifier": {verifier}}, ""); st != http.StatusOK {
		t.Fatalf("a new code of the public client: %d %v", st, body)
	}
}
