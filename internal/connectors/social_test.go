package connectors

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/oathid/oathid/ext/social"
	"github.com/oathid/oathid/internal/connectors/socialtest"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/upstream"
)

const (
	testRedirect = "https://login.example.com/v1/connections/con_test/callback"
	testNonce    = "test-nonce"
)

// result is the result of one sign-in through a module.
type result struct {
	acct social.Account
	// auth is the query of the authorization request.
	auth url.Values
	// formPost tells that the provider sent the response as a form POST.
	formPost bool
	err      error
}

// signIn runs one sign-in through the module of the connection with the test
// provider p: the authorization request, the response of the provider and the
// completion.
func signIn(t *testing.T, p *socialtest.Provider, c *store.Connection, secret, key string) result {
	t.Helper()
	ctx := context.Background()
	raw, err := json.Marshal(ConfigFor(c, secret, key))
	if err != nil {
		t.Fatal(err)
	}
	hc := upstream.NewClient(upstream.Config{Policy: outbound.New(socialtest.Loopback), RootCAs: p.Pool})
	conn := social.Connection{TenantID: "ten_test", ID: "con_test", Config: raw, HTTPClient: hc}
	var prov social.Provider = &oauth2Provider{}
	if c.Type == "oidc" {
		prov = newOIDC()
	}
	verifier := "test-verifier-0123456789-0123456789-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	start := social.Start{State: "flw_test.state", Nonce: testNonce, RedirectURI: testRedirect,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:])}
	authURL, err := prov.AuthorizationURL(ctx, conn, start)
	if err != nil {
		return result{err: err}
	}
	// The browser opens the authorization URL. It does not follow the redirect to
	// the callback.
	browser := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: p.Pool}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := browser.Get(authURL)
	if err != nil {
		t.Fatalf("authorization request: %v", err)
	}
	defer resp.Body.Close()
	out := result{auth: p.LastAuthorization()}
	var values url.Values
	switch resp.StatusCode {
	case http.StatusOK:
		var fp socialtest.FormPost
		if err := json.NewDecoder(resp.Body).Decode(&fp); err != nil {
			t.Fatal(err)
		}
		values, out.formPost = url.Values{}, true
		for k, v := range fp.Values {
			values.Set(k, v)
		}
	case http.StatusFound:
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		values = loc.Query()
	default:
		t.Fatalf("authorization response: status %d", resp.StatusCode)
	}
	if values.Get("state") != start.State {
		t.Fatalf("the provider returned the state %q, want %q", values.Get("state"), start.State)
	}
	out.acct, out.err = prov.Complete(ctx, conn, social.Completion{Code: values.Get("code"), CodeVerifier: verifier,
		Nonce: testNonce, RedirectURI: testRedirect})
	return out
}

// presetConnection returns a connection of the preset with the values of the
// preset, as the Admin API makes it.
func presetConnection(t *testing.T, preset string) *store.Connection {
	t.Helper()
	p, ok := LookupPreset(preset)
	if !ok {
		t.Fatalf("no preset %s", preset)
	}
	name := preset
	return &store.Connection{TenantID: "ten_test", ID: "con_test", Type: p.Type, Preset: &name, Enabled: true,
		TrustEmailVerified: true, Config: store.ConnectionConfig{
			ClientID: socialtest.ClientID, Issuer: p.Issuer, AuthorizationEndpoint: p.AuthorizationEndpoint,
			TokenEndpoint: p.TokenEndpoint, UserinfoEndpoint: p.UserinfoEndpoint, Scopes: p.Scopes, Mapping: DefaultMapping(),
		}}
}

// atProvider changes the endpoints of an OAuth 2.0 connection to the endpoints of
// the test provider.
func atProvider(c *store.Connection, p *socialtest.Provider) {
	c.Config.AuthorizationEndpoint = p.Endpoint("authorize")
	c.Config.TokenEndpoint = p.Endpoint("token")
	c.Config.UserinfoEndpoint = p.Endpoint("userinfo")
}

func scopesOf(q url.Values) string { return q.Get("scope") }

func TestPresetValues(t *testing.T) {
	for _, tc := range []struct {
		preset, typ string
		trust       bool
	}{
		{PresetGoogle, "oidc", true}, {PresetApple, "oidc", true}, {PresetMicrosoft, "oidc", false},
		{PresetFacebook, "oauth2", false}, {PresetGitHub, "oauth2", false},
	} {
		p, ok := LookupPreset(tc.preset)
		if !ok || p.Type != tc.typ || p.TrustEmailVerified != tc.trust {
			t.Errorf("preset %s: %+v, want the type %s and trust_email_verified %v", tc.preset, p, tc.typ, tc.trust)
		}
		for _, u := range []string{p.Issuer, p.AuthorizationEndpoint, p.TokenEndpoint, p.UserinfoEndpoint} {
			if u != "" && !strings.HasPrefix(u, "https://") {
				t.Errorf("preset %s: the URL %s does not use https", tc.preset, u)
			}
		}
	}
	if _, ok := LookupPreset("myspace"); ok {
		t.Error("an unknown preset exists")
	}
}

// Google: an ID token can have the issuer "accounts.google.com" without the scheme.
func TestPresetGoogle(t *testing.T) {
	p := socialtest.New(t)
	p.SetAccount(socialtest.Account{Subject: "g-1001", Claims: map[string]any{
		"email": "ada@example.com", "email_verified": true, "name": "Ada", "amr": []string{"pwd"}}})
	p.Tamper(func(c map[string]any) { c["iss"] = "accounts.google.com" })
	c := presetConnection(t, PresetGoogle)
	c.Config.Issuer = p.URL()
	r := signIn(t, p, c, socialtest.ClientSecret, "")
	if r.err != nil {
		t.Fatalf("sign-in: %v", r.err)
	}
	if r.acct.Subject != "g-1001" || r.acct.Claims["email"] != "ada@example.com" || r.acct.Claims["email_verified"] != true {
		t.Errorf("account %+v", r.acct)
	}
	if got := scopesOf(r.auth); got != "openid email profile" {
		t.Errorf("scope %q", got)
	}
	if r.auth.Get("nonce") != testNonce || r.auth.Get("code_challenge_method") != "S256" || r.auth.Get("response_mode") != "" {
		t.Errorf("authorization request %v", r.auth)
	}
	// A generic connection does not accept the issuer without the scheme.
	c.Preset = nil
	if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err == nil || !strings.Contains(r.err.Error(), "issuer") {
		t.Errorf("a generic connection accepted the issuer accounts.google.com: %v", r.err)
	}
}

// appleKey returns a new P-256 key and its PKCS #8 PEM text.
func appleKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// Apple: the response is a form POST, the client secret is a JWT that the module
// signs with the private key, and email_verified is a string.
func TestPresetApple(t *testing.T) {
	p := socialtest.New(t)
	k, pemText := appleKey(t)
	p.AppleKey(&k.PublicKey, "TEAM123456", "KEY1234567")
	p.SetAccount(socialtest.Account{Subject: "001234.abcd", Claims: map[string]any{
		"email": "ada@privaterelay.appleid.com", "email_verified": "true", "is_private_email": "true"}})
	c := presetConnection(t, PresetApple)
	c.Config.Issuer = p.URL()
	c.Config.AppleTeamID, c.Config.AppleKeyID = "TEAM123456", "KEY1234567"
	r := signIn(t, p, c, "", pemText)
	if r.err != nil {
		t.Fatalf("sign-in: %v (provider: %s)", r.err, p.AppleSecretError())
	}
	if !r.formPost || r.auth.Get("response_mode") != "form_post" {
		t.Errorf("the authorization request has no response_mode=form_post: %v", r.auth)
	}
	if got := scopesOf(r.auth); got != "openid email name" {
		t.Errorf("scope %q", got)
	}
	if r.acct.Subject != "001234.abcd" || r.acct.Claims["email_verified"] != true {
		t.Errorf("account %+v", r.acct)
	}
	if p.LastToken().Get("client_secret") == "" {
		t.Error("the token request has no client secret JWT")
	}
	// A different key gives a client secret that the provider refuses.
	_, other := appleKey(t)
	if r := signIn(t, p, c, "", other); r.err == nil {
		t.Error("the provider accepted a client secret JWT of a different key")
	}
}

func TestParseApplePrivateKey(t *testing.T) {
	_, pemText := appleKey(t)
	if _, err := ParseApplePrivateKey(pemText); err != nil {
		t.Fatalf("valid key: %v", err)
	}
	k384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k384)
	for name, v := range map[string]string{
		"empty":  "",
		"text":   "not a key",
		"P-384":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"public": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	} {
		if _, err := ParseApplePrivateKey(v); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// Microsoft: the issuer of the discovery document has the placeholder {tenantid},
// and the optional claim xms_edov tells if the email address is verified.
func TestPresetMicrosoft(t *testing.T) {
	const tid = "9188040d-6c67-4c5b-b112-36a304b66dad"
	p := socialtest.New(t)
	p.SetIssuer(p.URL() + "/{tenantid}/v2.0")
	c := presetConnection(t, PresetMicrosoft)
	c.Config.Issuer = p.URL()

	p.SetAccount(socialtest.Account{Subject: "ms-1", Claims: map[string]any{"tid": tid, "email": "ada@example.com", "xms_edov": true}})
	r := signIn(t, p, c, socialtest.ClientSecret, "")
	if r.err != nil {
		t.Fatalf("sign-in: %v", r.err)
	}
	if r.acct.Subject != "ms-1" || r.acct.Claims["email_verified"] != true {
		t.Errorf("account %+v", r.acct)
	}

	// Without xms_edov, the email address is not verified, also if the account
	// gives email_verified.
	p.SetAccount(socialtest.Account{Subject: "ms-2", Claims: map[string]any{"tid": tid, "email": "ada@example.com", "email_verified": true}})
	if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err != nil || r.acct.Claims["email_verified"] != false {
		t.Errorf("without xms_edov: %+v, %v", r.acct, r.err)
	}

	// The claim iss must agree with the claim tid.
	p.SetAccount(socialtest.Account{Subject: "ms-3", Claims: map[string]any{"tid": tid}})
	p.Tamper(func(c map[string]any) { c["tid"] = "00000000-0000-0000-0000-000000000000" })
	if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err == nil {
		t.Error("the module accepted an issuer of a different tenant")
	}
	p.Tamper(nil)

	// A generic connection does not accept the placeholder in the discovery document.
	c.Preset = nil
	if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err == nil || !strings.Contains(r.err.Error(), "discovery") {
		t.Errorf("a generic connection accepted the issuer with the placeholder: %v", r.err)
	}
}

// Facebook: OAuth 2.0 with the client secret in the form, the fields of the
// userinfo request, the subject in the member id, and a confirmed email address.
func TestPresetFacebook(t *testing.T) {
	p := socialtest.New(t)
	p.ClientAuth("post")
	p.SetAccount(socialtest.Account{Subject: "ignored", Claims: map[string]any{"id": "10229", "name": "Ada", "email": "ada@example.com"}})
	c := presetConnection(t, PresetFacebook)
	atProvider(c, p)
	r := signIn(t, p, c, socialtest.ClientSecret, "")
	if r.err != nil {
		t.Fatalf("sign-in: %v", r.err)
	}
	if r.acct.Subject != "10229" || r.acct.Claims["email_verified"] != true || r.acct.Claims["name"] != "Ada" {
		t.Errorf("account %+v", r.acct)
	}
	if got := p.LastUserinfo().Get("fields"); got != "id,name,email" {
		t.Errorf("fields %q", got)
	}
	if got := scopesOf(r.auth); got != "email public_profile" {
		t.Errorf("scope %q", got)
	}
	if r.auth.Get("nonce") != "" || r.auth.Get("code_challenge") == "" {
		t.Errorf("authorization request %v", r.auth)
	}
	// Without an email address, the address is not verified.
	p.SetAccount(socialtest.Account{Subject: "ignored", Claims: map[string]any{"id": "10230"}})
	if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err != nil || r.acct.Claims["email_verified"] != false {
		t.Errorf("without email: %+v, %v", r.acct, r.err)
	}
}

// GitHub: the subject is the numeric member id, and the primary address of the
// emails endpoint replaces the public address.
func TestPresetGitHub(t *testing.T) {
	p := socialtest.New(t)
	p.ClientAuth("post")
	p.SetAccount(socialtest.Account{Subject: "ignored",
		Claims: map[string]any{"id": 9007199254740993, "login": "ada", "name": nil, "email": "public@example.com", "avatar_url": "https://example.com/a.png"},
		Emails: []map[string]any{
			{"email": "other@example.com", "primary": false, "verified": true},
			{"email": "ada@example.com", "primary": true, "verified": true},
		}})
	c := presetConnection(t, PresetGitHub)
	atProvider(c, p)
	r := signIn(t, p, c, socialtest.ClientSecret, "")
	if r.err != nil {
		t.Fatalf("sign-in: %v", r.err)
	}
	if r.acct.Subject != "9007199254740993" {
		t.Errorf("subject %q: a large numeric ID must keep its digits", r.acct.Subject)
	}
	if r.acct.Claims["email"] != "ada@example.com" || r.acct.Claims["email_verified"] != true ||
		r.acct.Claims["preferred_username"] != "ada" || r.acct.Claims["picture"] != "https://example.com/a.png" {
		t.Errorf("claims %+v", r.acct.Claims)
	}
	if got := scopesOf(r.auth); got != "read:user user:email" {
		t.Errorf("scope %q", got)
	}
	// A primary address that GitHub did not verify is not verified.
	p.SetAccount(socialtest.Account{Subject: "ignored", Claims: map[string]any{"id": 7, "email": "public@example.com"},
		Emails: []map[string]any{{"email": "ada@example.com", "primary": true, "verified": false}}})
	if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err != nil || r.acct.Claims["email"] != "ada@example.com" ||
		r.acct.Claims["email_verified"] != false {
		t.Errorf("unverified primary address: %+v, %v", r.acct, r.err)
	}
}

// genericOIDC returns a generic OpenID Connect connection to the test provider.
func genericOIDC(p *socialtest.Provider) *store.Connection {
	return &store.Connection{TenantID: "ten_test", ID: "con_test", Type: "oidc", Enabled: true, TrustEmailVerified: true,
		Config: store.ConnectionConfig{ClientID: socialtest.ClientID, Issuer: p.URL(), Scopes: []string{"email"}}}
}

func TestOIDCChecksIDToken(t *testing.T) {
	p := socialtest.New(t)
	p.SetAccount(socialtest.Account{Subject: "s-1", Claims: map[string]any{"email": "ada@example.com", "email_verified": true}})
	c := genericOIDC(p)
	r := signIn(t, p, c, socialtest.ClientSecret, "")
	if r.err != nil {
		t.Fatalf("sign-in: %v", r.err)
	}
	if got := scopesOf(r.auth); got != "openid email" {
		t.Errorf("the module did not add the scope openid: %q", got)
	}
	for name, tamper := range map[string]func(map[string]any){
		"nonce":     func(c map[string]any) { c["nonce"] = "a-different-nonce" },
		"no nonce":  func(c map[string]any) { delete(c, "nonce") },
		"issuer":    func(c map[string]any) { c["iss"] = "https://attacker.example.com" },
		"audience":  func(c map[string]any) { c["aud"] = "a-different-client" },
		"azp":       func(c map[string]any) { c["aud"] = []string{socialtest.ClientID, "other"}; c["azp"] = "other" },
		"expired":   func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"no expiry": func(c map[string]any) { delete(c, "exp") },
		"future":    func(c map[string]any) { c["iat"] = time.Now().Add(time.Hour).Unix() },
		"subject":   func(c map[string]any) { c["sub"] = "" },
	} {
		p.Tamper(tamper)
		r := signIn(t, p, c, socialtest.ClientSecret, "")
		if r.err == nil {
			t.Errorf("%s: the module accepted the ID token", name)
			continue
		}
		// The error contains no personal data.
		if strings.Contains(r.err.Error(), "ada@example.com") {
			t.Errorf("%s: the error contains the email address: %v", name, r.err)
		}
	}
	p.Tamper(nil)
	// An incorrect client secret fails at the token endpoint.
	if r := signIn(t, p, c, "a-different-secret", ""); r.err == nil || !strings.Contains(r.err.Error(), "invalid_client") {
		t.Errorf("incorrect secret: %v", r.err)
	}
	// A discovery document of a different issuer fails.
	p.SetIssuer("https://attacker.example.com")
	if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err == nil {
		t.Error("the module accepted a discovery document of a different issuer")
	}
}

// An OpenID Connect connection with an authorization endpoint and a token endpoint
// does not need the discovery document. If the issuer has one, the module examines
// the signature of the ID token with its key set. Else the TLS connection to the
// token endpoint identifies the provider.
func TestOIDCWithConfiguredEndpoints(t *testing.T) {
	p := socialtest.New(t)
	p.SetAccount(socialtest.Account{Subject: "s-2", Claims: map[string]any{"email": "ada@example.com", "email_verified": true}})
	c := genericOIDC(p)
	c.Config.AuthorizationEndpoint, c.Config.TokenEndpoint = p.Endpoint("authorize"), p.Endpoint("token")
	if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err != nil || r.acct.Subject != "s-2" {
		t.Fatalf("sign-in: %+v, %v", r.acct, r.err)
	}
	// With the discovery document, the module examines the signature.
	p.WrongKey(true)
	if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err == nil || !strings.Contains(r.err.Error(), "signature") {
		t.Fatalf("a signature of a different key with the discovery document: %v", r.err)
	}
	// Without the discovery document, the TLS connection to the token endpoint
	// identifies the provider.
	p.NoDiscovery(true)
	if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err != nil || r.acct.Subject != "s-2" {
		t.Fatalf("sign-in without the discovery document: %+v, %v", r.acct, r.err)
	}
	// The ID token still must have the issuer of the connection and the nonce.
	for name, tamper := range map[string]func(map[string]any){
		"nonce":  func(c map[string]any) { c["nonce"] = "other" },
		"issuer": func(c map[string]any) { c["iss"] = "https://attacker.example.com" },
	} {
		p.Tamper(tamper)
		if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err == nil {
			t.Errorf("%s: the module accepted the ID token without the discovery document", name)
		}
	}
	// A connection without configured endpoints needs the discovery document.
	p.Tamper(nil)
	c.Config.AuthorizationEndpoint, c.Config.TokenEndpoint = "", ""
	if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err == nil || !strings.Contains(r.err.Error(), "discovery") {
		t.Fatalf("sign-in without the discovery document and without endpoints: %v", r.err)
	}
}

// A temporary failure of the discovery does not turn off the check of the signature
// for a connection with configured endpoints: the sign-in fails. Only an issuer
// without a document (404) gives a connection without a key set.
func TestOIDCDiscoveryFailureKeepsTheSignatureCheck(t *testing.T) {
	p := socialtest.New(t)
	p.SetAccount(socialtest.Account{Subject: "s-3", Claims: map[string]any{"email": "ada@example.com", "email_verified": true}})
	c := genericOIDC(p)
	c.Config.AuthorizationEndpoint, c.Config.TokenEndpoint = p.Endpoint("authorize"), p.Endpoint("token")
	p.WrongKey(true)
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusInternalServerError, http.StatusForbidden} {
		p.DiscoveryStatus(status)
		if r := signIn(t, p, c, socialtest.ClientSecret, ""); r.err == nil {
			t.Errorf("discovery status %d: the module accepted an ID token without the check of the signature", status)
		}
	}
}

// Without a key set, only a token endpoint with TLS can replace the check of the
// signature (OpenID Connect Core 1.0, section 3.1.3.7, item 6). For an http token
// endpoint of the dev role, the key set is necessary.
func TestOIDCWithoutKeySetNeedsTLS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(map[string]any{"iss": "http://idp.test", "aud": "client", "sub": "s-4",
		"exp": time.Now().Add(time.Minute).Unix(), "nonce": testNonce}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	cfg := SocialConfig{ClientID: "client", Issuer: "http://idp.test"}
	m := newOIDC()
	if _, err := m.verifyIDToken(context.Background(), social.Connection{}, cfg,
		endpoints{Issuer: cfg.Issuer, Token: "http://idp.test/token"}, raw, testNonce); err == nil {
		t.Fatal("the module accepted an ID token without a key set from an http token endpoint")
	}
	if _, err := m.verifyIDToken(context.Background(), social.Connection{}, cfg,
		endpoints{Issuer: cfg.Issuer, Token: "https://idp.test/token"}, raw, testNonce); err != nil {
		t.Fatalf("an https token endpoint without a key set: %v", err)
	}
}

// The cache keeps a maximum of maxCacheEntries documents.
func TestCacheLimit(t *testing.T) {
	c := newCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	c.mu.Lock()
	for i := range maxCacheEntries + 10 {
		c.put("https://idp.example.com/"+string(rune('a'+i%26))+time.Duration(i).String(), cacheEntry{at: now.Add(time.Duration(i) * time.Second)})
	}
	n := len(c.entries)
	c.mu.Unlock()
	if n != maxCacheEntries {
		t.Fatalf("the cache has %d documents, want %d", n, maxCacheEntries)
	}
}

// The email address of the userinfo endpoint completes the claims of an ID token
// without an email address.
func TestOIDCUserinfo(t *testing.T) {
	p := socialtest.New(t)
	p.SetAccount(socialtest.Account{Subject: "s-3", Claims: map[string]any{"name": "Ada"}})
	c := genericOIDC(p)
	r := signIn(t, p, c, socialtest.ClientSecret, "")
	if r.err != nil || r.acct.Claims["name"] != "Ada" || r.acct.Claims["email_verified"] != false {
		t.Fatalf("sign-in: %+v, %v", r.acct, r.err)
	}
}

// The module refuses a connection to a loopback address without an allowed
// network.
func TestSocialUsesUpstreamClient(t *testing.T) {
	p := socialtest.New(t)
	raw, _ := json.Marshal(ConfigFor(genericOIDC(p), socialtest.ClientSecret, ""))
	conn := social.Connection{TenantID: "ten_test", ID: "con_test", Config: raw,
		HTTPClient: upstream.NewClient(upstream.Config{RootCAs: p.Pool})}
	_, err := newOIDC().AuthorizationURL(context.Background(), conn, social.Start{State: "s", Nonce: "n", CodeChallenge: "c", RedirectURI: testRedirect})
	if err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("discovery at 127.0.0.1 gave %v, want a refusal", err)
	}
}

func TestSocialModules(t *testing.T) {
	set := NewSet(Config{})
	for typ, want := range map[string]string{"oidc": SocialOIDC, "oauth2": SocialOAuth2, "saml": ""} {
		if got := SocialModule(typ); got != want {
			t.Errorf("SocialModule(%s) = %q, want %q", typ, got, want)
		}
		if want == "" {
			continue
		}
		if _, err := set.Social(want); err != nil {
			t.Errorf("Social(%s): %v", want, err)
		}
	}
}
