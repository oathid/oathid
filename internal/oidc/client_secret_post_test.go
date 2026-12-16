package oidc_test

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

const (
	postClient   = "cli_post"
	postSecret   = "post-secret-value"
	postRedirect = "https://post.example/callback"
)

// addPostClient adds a confidential client with client_secret_post to the tenant.
func (e *env) addPostClient() {
	e.t.Helper()
	hash := id.HashString(postSecret)
	c := &store.Client{
		TenantID: e.ten.ID, ID: postClient, Name: "Post client", FirstParty: true, RedirectURIs: []string{postRedirect},
		GrantTypes:              []string{"authorization_code", "refresh_token", "client_credentials"},
		Scopes:                  []string{"openid", "email", "offline_access", "orders:read"},
		TokenEndpointAuthMethod: "client_secret_post", SecretHash: &hash, IDTokenAlg: "RS256",
	}
	if err := e.s.Q().CreateClient(e.ctx, c); err != nil {
		e.t.Fatal(err)
	}
}

// postRaw sends a form to path. The query goes to the URL of the request.
func (e *env) postRaw(path string, query, form url.Values, user, pass string) (int, map[string]any) {
	e.t.Helper()
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	return e.post(path, form, user, pass)
}

// TestClientSecretPost: a client with client_secret_post sends client_id and
// client_secret in the form body (RFC 6749, section 2.3.1). Each client uses only
// the method of its registration, and a request uses only one method.
func TestClientSecretPost(t *testing.T) {
	e := newEnv(t)
	e.addPostClient()
	cc := func(extra url.Values) url.Values {
		f := url.Values{"grant_type": {"client_credentials"}, "scope": {"orders:read"}}
		for k, v := range extra {
			f[k] = v
		}
		return f
	}

	status, body := e.post("/oauth2/token", cc(url.Values{"client_id": {postClient}, "client_secret": {postSecret}}), "", "")
	if status != http.StatusOK || body["scope"] != "orders:read" {
		t.Fatalf("client_secret_post: %d %v", status, body)
	}
	if at, _ := e.claims(body["access_token"].(string)); at["sub"] != postClient || at["client_id"] != postClient {
		t.Fatalf("access token = %v", at)
	}

	refusals := []struct {
		name       string
		query      url.Values
		form       url.Values
		user, pass string
		status     int
		code       string
	}{
		{"wrong secret", nil, cc(url.Values{"client_id": {postClient}, "client_secret": {"wrong"}}), "", "", 401, "invalid_client"},
		{"no secret", nil, cc(url.Values{"client_id": {postClient}}), "", "", 401, "invalid_client"},
		{"empty secret", nil, cc(url.Values{"client_id": {postClient}, "client_secret": {""}}), "", "", 401, "invalid_client"},
		{"secret without client_id", nil, cc(url.Values{"client_secret": {postSecret}}), "", "", 401, "invalid_client"},
		{"unknown client", nil, cc(url.Values{"client_id": {"cli_unknown"}, "client_secret": {postSecret}}), "", "", 401, "invalid_client"},
		// RFC 6749, section 2.3.1: never in the request URI.
		{"secret in the query", url.Values{"client_secret": {postSecret}}, cc(url.Values{"client_id": {postClient}}), "", "", 400, "invalid_request"},
		{"secret in the query and the body", url.Values{"client_secret": {postSecret}},
			cc(url.Values{"client_id": {postClient}, "client_secret": {postSecret}}), "", "", 400, "invalid_request"},
		// A method that is not the method of the registration.
		{"post client with basic", nil, cc(nil), postClient, postSecret, 401, "invalid_client"},
		{"basic client with post", nil, cc(url.Values{"client_id": {svcClient}, "client_secret": {svcSecret}}), "", "", 401, "invalid_client"},
		{"public client with post", nil, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"},
			"client_id": {spaClient}, "client_secret": {"any"}}, "", "", 401, "invalid_client"},
		{"private_key_jwt client with post", nil, cc(url.Values{"client_id": {jwtClient}, "client_secret": {"any"}}), "", "", 401, "invalid_client"},
		// Two methods in one request (RFC 6749, sections 2.3 and 5.2).
		{"post and basic", nil, cc(url.Values{"client_id": {postClient}, "client_secret": {postSecret}}), postClient, postSecret, 400, "invalid_request"},
		{"basic and post", nil, cc(url.Values{"client_secret": {svcSecret}}), svcClient, svcSecret, 400, "invalid_request"},
		{"post and assertion", nil, cc(url.Values{"client_id": {jwtClient}, "client_secret": {"any"},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {e.assertion(e.ten.Issuer, time.Now().Add(5*time.Minute))}}), "", "", 400, "invalid_request"},
	}
	for _, tt := range refusals {
		status, body := e.postRaw("/oauth2/token", tt.query, tt.form, tt.user, tt.pass)
		if status != tt.status || body["error"] != tt.code {
			t.Errorf("%s: %d %v, want %d %s", tt.name, status, body, tt.status, tt.code)
		}
	}
	// The client_secret_basic client authenticates with the header.
	if status, body := e.post("/oauth2/token", cc(nil), svcClient, svcSecret); status != http.StatusOK {
		t.Fatalf("client_secret_basic: %d %v", status, body)
	}
}

// TestClientSecretPostRevoke: the revocation endpoint accepts client_secret_post.
func TestClientSecretPostRevoke(t *testing.T) {
	e := newEnv(t)
	e.addPostClient()
	auth := url.Values{"client_id": {postClient}, "client_secret": {postSecret}}
	_, _, cookie := e.signIn("post@example.com", "Post")
	tok := e.secretPostTokens(cookie, auth)
	rt := tok["refresh_token"].(string)

	if status, body := e.post("/oauth2/revoke", url.Values{"token": {rt}, "client_id": {postClient}, "client_secret": {"wrong"}}, "", ""); status != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("revoke with a wrong secret: %d %v", status, body)
	}
	if status, body := e.post("/oauth2/revoke", url.Values{"token": {rt}}, postClient, postSecret); status != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("revoke with basic: %d %v", status, body)
	}
	if status, body := e.post("/oauth2/revoke", url.Values{"token": {rt}, "client_id": {postClient}, "client_secret": {postSecret}}, "", ""); status != http.StatusOK {
		t.Fatalf("revoke: %d %v", status, body)
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}
	for k, v := range auth {
		form[k] = v
	}
	if status, body := e.post("/oauth2/token", form, "", ""); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("refresh after revoke: %d %v", status, body)
	}
}

// TestClientSecretPostPKCE: a confidential client with client_secret_post must also
// use PKCE S256.
func TestClientSecretPostPKCE(t *testing.T) {
	e := newEnv(t)
	e.addPostClient()
	_, _, cookie := e.signIn("pkce@example.com", "Pkce")
	// An authorization request without a code challenge gets an error.
	q := url.Values{
		"response_type": {"code"}, "client_id": {postClient}, "redirect_uri": {postRedirect}, "scope": {"openid"},
		"state": {"st1"}, "nonce": {"n1"},
	}
	resp := e.get("/oauth2/authorize?"+q.Encode(), cookie, nil)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || loc == nil || !strings.HasPrefix(loc.String(), postRedirect+"?") ||
		loc.Query().Get("error") != "invalid_request" || loc.Query().Get("code") != "" {
		t.Fatalf("authorize without PKCE: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	// A token request without the code verifier gets an error.
	verifier, challenge := pkce()
	code := e.secretPostAuthorize(cookie, challenge)
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {postRedirect},
		"client_id": {postClient}, "client_secret": {postSecret},
	}
	if status, body := e.post("/oauth2/token", form, "", ""); status != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Fatalf("token without code_verifier: %d %v", status, body)
	}
	form.Set("code_verifier", verifier)
	if status, body := e.post("/oauth2/token", form, "", ""); status != http.StatusOK || body["id_token"] == nil {
		t.Fatalf("token with code_verifier: %d %v", status, body)
	}
}

// secretPostAuthorize sends an authorization request of the client_secret_post client
// with the session cookie and returns the code.
func (e *env) secretPostAuthorize(cookie, challenge string) string {
	e.t.Helper()
	q := url.Values{
		"response_type": {"code"}, "client_id": {postClient}, "redirect_uri": {postRedirect},
		"scope": {"openid offline_access"}, "state": {"st1"}, "nonce": {"n1"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	resp := e.get("/oauth2/authorize?"+q.Encode(), cookie, nil)
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound || loc.Query().Get("code") == "" {
		e.t.Fatalf("authorize: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	return loc.Query().Get("code")
}

// secretPostTokens gets the tokens of a code of the client_secret_post client.
func (e *env) secretPostTokens(cookie string, auth url.Values) map[string]any {
	e.t.Helper()
	verifier, challenge := pkce()
	code := e.secretPostAuthorize(cookie, challenge)
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {postRedirect}, "code_verifier": {verifier},
	}
	for k, v := range auth {
		form[k] = v
	}
	status, body := e.post("/oauth2/token", form, "", "")
	if status != http.StatusOK || body["refresh_token"] == nil {
		e.t.Fatalf("token: %d %v", status, body)
	}
	return body
}
