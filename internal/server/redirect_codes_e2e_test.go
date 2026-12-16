package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestRedirectURIRemovalRemovesCodesEndToEnd: a PATCH that removes a redirect URI
// of a client removes the codes for that URI that the client did not exchange. The
// token endpoint then refuses such a code. A code for a redirect URI that stays
// works.
func TestRedirectURIRemovalRemovesCodesEndToEnd(t *testing.T) {
	e := newE2E(t)
	e.signIn("codes@example.com") // The session of the browser.
	const gone, stays = "https://app.example.com/gone", "https://app.example.com/stays"
	var c struct {
		ID string `json:"id"`
	}
	clients := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/clients"
	if st := e.jsonDo("POST", clients, map[string]any{
		"name": "App", "first_party": true, "token_endpoint_auth_method": "none",
		"redirect_uris": []string{gone, stays}, "scopes": []string{"openid"},
	}, map[string]string{"Authorization": "Bearer " + devKey}, &c); st != http.StatusCreated {
		t.Fatalf("create the client: %d %+v", st, c)
	}
	verifier, challenge := pkce()
	code := func(redirect string) string {
		t.Helper()
		q := url.Values{
			"client_id": {c.ID}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"openid"},
			"state": {"st"}, "nonce": {"n"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
		}
		resp, body := e.do("GET", e.pub.URL+"/oauth2/authorize?"+q.Encode(), nil, nil)
		loc, err := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != http.StatusFound || err != nil || !strings.HasPrefix(loc.String(), redirect) || loc.Query().Get("code") == "" {
			t.Fatalf("authorize: %d %s %s", resp.StatusCode, resp.Header.Get("Location"), body)
		}
		return loc.Query().Get("code")
	}
	exchange := func(code, redirect string) (int, map[string]any) {
		t.Helper()
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
			"client_id": {c.ID}, "code_verifier": {verifier}}
		resp, body := e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader(form.Encode()),
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		return resp.StatusCode, m
	}
	goneCode, staysCode := code(gone), code(stays)

	hdr := map[string]string{"Authorization": "Bearer " + devKey, "If-Match": `"v1"`}
	var patched map[string]any
	if st := e.jsonDo("PATCH", clients+"/"+c.ID, map[string]any{"redirect_uris": []string{stays}}, hdr, &patched); st != http.StatusOK {
		t.Fatalf("PATCH: %d %v", st, patched)
	}
	if st, body := exchange(goneCode, gone); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("the code for the removed redirect URI: %d %v", st, body)
	}
	if st, body := exchange(staysCode, stays); st != http.StatusOK || body["id_token"] == nil {
		t.Fatalf("the code for the redirect URI that stays: %d %v", st, body)
	}
}

// TestRemovedRedirectURICodeRefusedEndToEnd: the token endpoint refuses a code whose
// redirect URI the client does not have at the time of the exchange. This also
// covers a code that the authorization endpoint issued while a PATCH removed the
// redirect URI.
func TestRemovedRedirectURICodeRefusedEndToEnd(t *testing.T) {
	e := newE2E(t)
	e.signIn("race@example.com") // The session of the browser.
	const gone = "https://app.example.com/gone"
	var c struct {
		ID string `json:"id"`
	}
	if st := e.jsonDo("POST", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/clients", map[string]any{
		"name": "App", "first_party": true, "token_endpoint_auth_method": "none",
		"redirect_uris": []string{gone, "https://app.example.com/stays"}, "scopes": []string{"openid"},
	}, map[string]string{"Authorization": "Bearer " + devKey}, &c); st != http.StatusCreated {
		t.Fatalf("create the client: %d %+v", st, c)
	}
	verifier, challenge := pkce()
	q := url.Values{
		"client_id": {c.ID}, "redirect_uri": {gone}, "response_type": {"code"}, "scope": {"openid"},
		"state": {"st"}, "nonce": {"n"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	resp, _ := e.do("GET", e.pub.URL+"/oauth2/authorize?"+q.Encode(), nil, nil)
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		t.Fatalf("authorize: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// The change of the store without the Admin API keeps the code, as a code that
	// the authorization endpoint issues during the PATCH.
	ctx := context.Background()
	stored, err := e.s.Q().GetClient(ctx, e.tn.ID, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	stored.RedirectURIs = []string{"https://app.example.com/stays"}
	if err := e.s.Q().UpdateClient(ctx, stored, 0); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {gone},
		"client_id": {c.ID}, "code_verifier": {verifier}}
	resp, body := e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader(form.Encode()),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	if resp.StatusCode != http.StatusBadRequest || m["error"] != "invalid_grant" {
		t.Fatalf("the code for the removed redirect URI: %d %v", resp.StatusCode, m)
	}
}
