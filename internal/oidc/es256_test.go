package oidc_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

const (
	esClient     = "cli_es"
	esSvcClient  = "cli_es_svc"
	defaultAlgCl = "cli_default"
)

var rpScopes = []string{"openid", "email", "profile", "offline_access"}

func (e *env) addClient(c *store.Client) {
	e.t.Helper()
	c.TenantID = e.ten.ID
	if err := e.s.Tx(e.ctx, func(q *store.Q) error { return q.CreateClient(e.ctx, c) }); err != nil {
		e.t.Fatal(err)
	}
}

// addAppClient adds a first-party public client with the signing algorithm alg. An
// empty alg is a client without the field.
func (e *env) addAppClient(clientID, alg string) {
	e.t.Helper()
	e.addClient(&store.Client{ID: clientID, Name: "App " + clientID, FirstParty: true, RedirectURIs: []string{spaRedirect},
		PostLogoutRedirectURIs: []string{spaPostLogout}, GrantTypes: []string{"authorization_code", "refresh_token"},
		Scopes: rpScopes, TokenEndpointAuthMethod: "none", IDTokenAlg: alg})
}

// relyingParty makes a relying party of zitadel/oidc that accepts only the ID token
// algorithms of the discovery document.
func (e *env) relyingParty(clientID string) (rp.RelyingParty, *zoidc.DiscoveryConfiguration) {
	e.t.Helper()
	party, err := rp.NewRelyingPartyOIDC(e.ctx, e.ten.Issuer, clientID, "", spaRedirect, rpScopes, rp.WithSigningAlgsFromDiscovery())
	if err != nil {
		e.t.Fatalf("discovery: %v", err)
	}
	disc, err := client.Discover(e.ctx, e.ten.Issuer, http.DefaultClient)
	if err != nil {
		e.t.Fatal(err)
	}
	return party, disc
}

// rpCodeTokens runs the authorize request with PKCE and the code exchange of the
// relying party. The relying party does a check of the ID token and of at_hash.
func (e *env) rpCodeTokens(party rp.RelyingParty, cookie string) *zoidc.Tokens[*zoidc.IDTokenClaims] {
	e.t.Helper()
	verifier, challenge := pkce()
	req, _ := http.NewRequest(http.MethodGet, rp.AuthURL("state-"+id.Secret(4), party, rp.WithCodeChallenge(challenge)), nil)
	req.AddCookie(&http.Cookie{Name: "oathid_session", Value: cookie})
	resp, err := e.http.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound || loc.Query().Get("code") == "" {
		e.t.Fatalf("authorize: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	tokens, err := rp.CodeExchange[*zoidc.IDTokenClaims](e.ctx, loc.Query().Get("code"), party, rp.WithCodeVerifier(verifier))
	if err != nil {
		e.t.Fatalf("code exchange: %v", err)
	}
	return tokens
}

// header returns the JOSE header of a JWT.
func header(t *testing.T, token string) jose.Header {
	t.Helper()
	jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil || len(jws.Signatures) != 1 {
		t.Fatalf("parse the token: %v", err)
	}
	return jws.Signatures[0].Header
}

// verifyAccessToken does a check of an access token as a resource server does. It
// uses the algorithms of the discovery document and a new copy of the JWKS. It also
// does a check of the issuer and the expiry.
func verifyAccessToken(e *env, disc *zoidc.DiscoveryConfiguration, token string) (*zoidc.AccessTokenClaims, error) {
	e.t.Helper()
	claims := new(zoidc.AccessTokenClaims)
	payload, err := zoidc.ParseToken(token, claims)
	if err != nil {
		return nil, err
	}
	keySet := rp.NewRemoteKeySet(http.DefaultClient, disc.JwksURI)
	if err := zoidc.CheckSignature(e.ctx, token, payload, claims, disc.IDTokenSigningAlgValuesSupported, keySet); err != nil {
		return nil, err
	}
	if err := zoidc.CheckIssuer(claims, disc.Issuer); err != nil {
		return nil, err
	}
	if err := zoidc.CheckExpiration(claims, 0); err != nil {
		return nil, err
	}
	return claims, nil
}

func (e *env) currentKID(alg jose.SignatureAlgorithm) string {
	e.t.Helper()
	k, err := e.km.Current(e.ctx, e.ten.ID, alg)
	if err != nil {
		e.t.Fatal(err)
	}
	return k.KID
}

// TestES256Client: a client with ES256 gets an ID token and an access token with
// alg ES256. The relying party of zitadel/oidc validates them with the discovery
// document and the JWKS. The verification paths of OathID accept them.
func TestES256Client(t *testing.T) {
	e := newEnv(t)
	e.addAppClient(esClient, "ES256")
	ident, _, cookie := e.signIn("es@example.com", "Elliptic Curve")
	party, disc := e.relyingParty(esClient)
	tokens := e.rpCodeTokens(party, cookie)
	esKID := e.currentKID(jose.ES256)

	if alg := tokens.IDTokenClaims.GetSignatureAlgorithm(); alg != jose.ES256 {
		t.Fatalf("ID token alg = %s", alg)
	}
	if h := header(t, tokens.IDToken); h.Algorithm != "ES256" || h.KeyID != esKID {
		t.Fatalf("ID token header = %+v", h)
	}
	if tokens.IDTokenClaims.Subject != ident.ID || tokens.IDTokenClaims.Email != "es@example.com" {
		t.Fatalf("ID token claims = %+v", tokens.IDTokenClaims)
	}
	h := header(t, tokens.AccessToken)
	if h.Algorithm != "ES256" || h.KeyID != esKID || h.ExtraHeaders[jose.HeaderType] != "at+jwt" {
		t.Fatalf("access token header = %+v", h)
	}
	at, err := verifyAccessToken(e, disc, tokens.AccessToken)
	if err != nil {
		t.Fatalf("access token: %v", err)
	}
	if at.Subject != ident.ID || at.GetSignatureAlgorithm() != jose.ES256 {
		t.Fatalf("access token claims = %+v", at)
	}

	// The userinfo endpoint accepts the ES256 access token.
	info, err := rp.Userinfo[*zoidc.UserInfo](e.ctx, tokens.AccessToken, tokens.TokenType, ident.ID, party)
	if err != nil || info.Email != "es@example.com" {
		t.Fatalf("userinfo: %v %+v", err, info)
	}

	// The refresh grant also gives ES256 tokens.
	next, err := rp.RefreshTokens[*zoidc.IDTokenClaims](e.ctx, party, tokens.RefreshToken, "", "")
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if next.IDTokenClaims.GetSignatureAlgorithm() != jose.ES256 || header(t, next.AccessToken).Algorithm != "ES256" {
		t.Fatalf("refresh tokens: ID token %s, access token %+v", next.IDTokenClaims.GetSignatureAlgorithm(), header(t, next.AccessToken))
	}
	if _, err := verifyAccessToken(e, disc, next.AccessToken); err != nil {
		t.Fatalf("refreshed access token: %v", err)
	}

	// The end session endpoint accepts the ES256 ID token as id_token_hint.
	q := url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {spaPostLogout}, "state": {"bye"}}
	resp := e.get("/oauth2/end_session?"+q.Encode(), cookie, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != spaPostLogout+"?state=bye" {
		t.Fatalf("end_session: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// TestClientWithoutAlgorithmGetsRS256: a client without the field gets RS256 tokens.
func TestClientWithoutAlgorithmGetsRS256(t *testing.T) {
	e := newEnv(t)
	e.addAppClient(defaultAlgCl, "")
	c, err := e.s.Q().GetClient(e.ctx, e.ten.ID, defaultAlgCl)
	if err != nil || c.IDTokenAlg != "RS256" {
		t.Fatalf("client %+v %v", c, err)
	}
	ident, _, cookie := e.signIn("rs@example.com", "RSA")
	party, disc := e.relyingParty(defaultAlgCl)
	tokens := e.rpCodeTokens(party, cookie)
	rsKID := e.currentKID(jose.RS256)
	if alg := tokens.IDTokenClaims.GetSignatureAlgorithm(); alg != jose.RS256 {
		t.Fatalf("ID token alg = %s", alg)
	}
	if h := header(t, tokens.IDToken); h.Algorithm != "RS256" || h.KeyID != rsKID {
		t.Fatalf("ID token header = %+v", h)
	}
	if h := header(t, tokens.AccessToken); h.Algorithm != "RS256" || h.KeyID != rsKID {
		t.Fatalf("access token header = %+v", h)
	}
	if at, err := verifyAccessToken(e, disc, tokens.AccessToken); err != nil || at.Subject != ident.ID {
		t.Fatalf("access token: %v", err)
	}
}

// TestES256ClientCredentials: the access token of the client_credentials grant
// also has the algorithm of the client.
func TestES256ClientCredentials(t *testing.T) {
	e := newEnv(t)
	hash := id.HashString(svcSecret)
	e.addClient(&store.Client{ID: esSvcClient, Name: "ES256 service", GrantTypes: []string{"client_credentials"},
		Scopes: []string{"orders:read"}, TokenEndpointAuthMethod: "client_secret_basic", SecretHash: &hash, IDTokenAlg: "ES256"})
	_, disc := e.relyingParty(spaClient)
	for _, c := range []struct{ client, alg string }{{esSvcClient, "ES256"}, {svcClient, "RS256"}} {
		status, body := e.post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}}, c.client, svcSecret)
		if status != http.StatusOK {
			t.Fatalf("%s: %d %v", c.client, status, body)
		}
		tok := body["access_token"].(string)
		if h := header(t, tok); h.Algorithm != c.alg || h.ExtraHeaders[jose.HeaderType] != "at+jwt" {
			t.Fatalf("%s: header %+v", c.client, h)
		}
		if at, err := verifyAccessToken(e, disc, tok); err != nil || at.Subject != c.client {
			t.Fatalf("%s: %v", c.client, err)
		}
	}
}

// TestES256TokensAfterRotation: after a rotation, the JWKS endpoint keeps the
// previous EC key, and the tokens that OathID signed with it stay valid.
func TestES256TokensAfterRotation(t *testing.T) {
	e := newEnv(t)
	e.addAppClient(esClient, "ES256")
	ident, _, cookie := e.signIn("rot@example.com", "Rotation")
	party, disc := e.relyingParty(esClient)
	tokens := e.rpCodeTokens(party, cookie)
	oldKID := header(t, tokens.AccessToken).KeyID
	if oldKID != e.currentKID(jose.ES256) {
		t.Fatalf("kid %s is not the current EC key", oldKID)
	}

	if err := e.s.Tx(e.ctx, func(q *store.Q) error { return e.km.Rotate(e.ctx, q, e.ten.ID) }); err != nil {
		t.Fatal(err)
	}
	e.km.Invalidate(e.ten.ID)
	newKID := e.currentKID(jose.ES256)
	if newKID == oldKID {
		t.Fatal("the rotation did not change the current EC key")
	}

	// The JWKS endpoint publishes the previous EC key.
	var set jose.JSONWebKeySet
	resp := e.get("/oauth2/jwks", "", nil)
	if err := jsonDecode(resp, &set); err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 6 {
		t.Fatalf("JWKS has %d keys, want 6", len(set.Keys))
	}
	old := set.Key(oldKID)
	if len(old) != 1 || old[0].Algorithm != "ES256" || !old[0].IsPublic() {
		t.Fatalf("JWKS key %s = %+v", oldKID, old)
	}

	// A client validates the tokens of before the rotation with the JWKS of after the
	// rotation.
	if _, err := verifyAccessToken(e, disc, tokens.AccessToken); err != nil {
		t.Fatalf("access token after the rotation: %v", err)
	}
	v := rp.NewIDTokenVerifier(disc.Issuer, esClient, rp.NewRemoteKeySet(http.DefaultClient, disc.JwksURI),
		rp.WithSupportedSigningAlgorithms(disc.IDTokenSigningAlgValuesSupported...))
	if _, err := rp.VerifyIDToken[*zoidc.IDTokenClaims](e.ctx, tokens.IDToken, v); err != nil {
		t.Fatalf("ID token after the rotation: %v", err)
	}
	// OathID also accepts the access token.
	if info, err := rp.Userinfo[*zoidc.UserInfo](e.ctx, tokens.AccessToken, tokens.TokenType, ident.ID, party); err != nil ||
		info.Subject != ident.ID {
		t.Fatalf("userinfo after the rotation: %v", err)
	}

	// New tokens have the new current EC key.
	next, err := rp.RefreshTokens[*zoidc.IDTokenClaims](e.ctx, party, tokens.RefreshToken, "", "")
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if h := header(t, next.AccessToken); h.KeyID != newKID || h.Algorithm != "ES256" {
		t.Fatalf("access token after the rotation: %+v", h)
	}
	if h := header(t, next.IDToken); h.KeyID != newKID || h.Algorithm != "ES256" {
		t.Fatalf("ID token after the rotation: %+v", h)
	}
}

func jsonDecode(resp *http.Response, v any) error {
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(v)
}
