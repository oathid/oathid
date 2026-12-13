package oidc_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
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
