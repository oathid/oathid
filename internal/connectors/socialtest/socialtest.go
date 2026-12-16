// Package socialtest is an OpenID Connect and OAuth 2.0 provider for tests. It runs
// on a TLS port of 127.0.0.1 with a test certificate, and keeps its state in
// memory. It uses no real account and no real secret.
package socialtest

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// The client of the provider. The values are for tests only.
const (
	ClientID     = "test-client"
	ClientSecret = "test-only-client-secret"
)

// Loopback is the allowed network of the upstream client for a test provider.
var Loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}

// Account is an account at the provider.
type Account struct {
	Subject string
	// Claims are the claims of the ID token and of the userinfo response, in
	// addition to the subject.
	Claims map[string]any
	// Emails is the response of the emails endpoint (GitHub), or nil.
	Emails []map[string]any
}

// grant is one authorization request of the provider.
type grant struct {
	nonce, challenge, redirectURI, scope, responseMode string
	// maxAge is the parameter max_age of the request. With it, the ID token has
	// auth_time (OpenID Connect Core 1.0, section 3.1.2.1).
	maxAge  string
	account Account
}

// Provider is the test provider.
type Provider struct {
	Server *httptest.Server
	// Pool has the certificate of the server.
	Pool *x509.CertPool

	key *rsa.PrivateKey
	kid string
	// other is a key that is not in the key set of the provider.
	other *rsa.PrivateKey

	mu sync.Mutex
	// Account is the account of the next authorization request.
	account Account
	grants  map[string]grant
	tokens  map[string]Account
	// The values that a test can change.
	issuer      string
	tamper      func(claims map[string]any)
	clientAuth  string
	appleKey    *ecdsa.PublicKey
	appleTeamID string
	appleKeyID  string
	deny        bool
	noDiscovery bool
	// discoveryStatus is the status of the discovery endpoint, if it is not 0.
	discoveryStatus int
	wrongKey        bool
	// The values of the requests that the provider received.
	lastAuth       url.Values
	lastToken      url.Values
	lastUserinfo   url.Values
	tokenRequests  int
	appleSecretErr string
}

// New starts a provider. The cleanup of the test stops it.
func New(t testing.TB) *Provider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &Provider{key: key, other: other, kid: "test-key-1", grants: map[string]grant{}, tokens: map[string]Account{}, clientAuth: "basic"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /jwks", p.jwks)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("GET /userinfo", p.userinfo)
	mux.HandleFunc("GET /userinfo/emails", p.emails)
	p.Server = httptest.NewTLSServer(mux)
	t.Cleanup(p.Server.Close)
	p.Pool = x509.NewCertPool()
	p.Pool.AddCert(p.Server.Certificate())
	p.issuer = p.Server.URL
	return p
}

// URL returns the base URL of the provider: the issuer by default.
func (p *Provider) URL() string { return p.Server.URL }

// Endpoint returns the URL of an endpoint: "authorize", "token", "userinfo", "jwks"
// or "userinfo/emails".
func (p *Provider) Endpoint(name string) string { return p.Server.URL + "/" + name }

// SetAccount sets the account of the next authorization requests.
func (p *Provider) SetAccount(a Account) {
	p.mu.Lock()
	p.account = a
	p.mu.Unlock()
}

// SetIssuer sets the issuer of the discovery document and of the ID tokens, for
// example a value with the placeholder {tenantid}.
func (p *Provider) SetIssuer(iss string) {
	p.mu.Lock()
	p.issuer = iss
	p.mu.Unlock()
}

// Tamper changes the claims of each ID token before the signature, for example to
// set an incorrect nonce. Nil: no change.
func (p *Provider) Tamper(fn func(claims map[string]any)) {
	p.mu.Lock()
	p.tamper = fn
	p.mu.Unlock()
}

// ClientAuth sets the client authentication that the token endpoint accepts:
// "basic", "post" or "apple" (the client secret JWT of Sign in with Apple).
func (p *Provider) ClientAuth(method string) {
	p.mu.Lock()
	p.clientAuth = method
	p.mu.Unlock()
}

// AppleKey sets the public key, the team ID and the key ID of the client secret JWT.
func (p *Provider) AppleKey(pub *ecdsa.PublicKey, teamID, keyID string) {
	p.mu.Lock()
	p.appleKey, p.appleTeamID, p.appleKeyID, p.clientAuth = pub, teamID, keyID, "apple"
	p.mu.Unlock()
}

// Deny makes the authorization endpoint answer with the error access_denied.
func (p *Provider) Deny(v bool) {
	p.mu.Lock()
	p.deny = v
	p.mu.Unlock()
}

// NoDiscovery makes the discovery endpoint answer 404.
func (p *Provider) NoDiscovery(v bool) {
	p.mu.Lock()
	p.noDiscovery = v
	p.mu.Unlock()
}

// DiscoveryStatus makes the discovery endpoint give the status, for example a
// temporary failure. 0 gives the document.
func (p *Provider) DiscoveryStatus(status int) {
	p.mu.Lock()
	p.discoveryStatus = status
	p.mu.Unlock()
}

// WrongKey makes the provider sign each ID token with a key that is not in its key
// set, with the key ID of its key.
func (p *Provider) WrongKey(v bool) {
	p.mu.Lock()
	p.wrongKey = v
	p.mu.Unlock()
}

// LastAuthorization returns the query of the last authorization request.
func (p *Provider) LastAuthorization() url.Values {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastAuth
}

// LastToken returns the form of the last token request.
func (p *Provider) LastToken() url.Values {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastToken
}

// LastUserinfo returns the query of the last userinfo request.
func (p *Provider) LastUserinfo() url.Values {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastUserinfo
}

// TokenRequests returns the number of token requests.
func (p *Provider) TokenRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tokenRequests
}

// AppleSecretError returns the cause of the last client secret JWT that the
// provider refused, or an empty string.
func (p *Provider) AppleSecretError() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.appleSecretErr
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *Provider) discovery(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	iss, missing, status := p.issuer, p.noDiscovery, p.discoveryStatus
	p.mu.Unlock()
	if missing {
		http.NotFound(w, r)
		return
	}
	if status != 0 {
		writeJSON(w, status, map[string]any{"error": "temporarily_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer": iss, "authorization_endpoint": p.Endpoint("authorize"), "token_endpoint": p.Endpoint("token"),
		"userinfo_endpoint": p.Endpoint("userinfo"), "jwks_uri": p.Endpoint("jwks"),
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &p.key.PublicKey, KeyID: p.kid, Algorithm: string(jose.RS256), Use: "sig"},
	}})
}

// FormPost is the response of the authorization endpoint for response_mode=
// form_post: the test sends the values to Action with a POST, as the browser does.
type FormPost struct {
	Action string            `json:"action"`
	Values map[string]string `json:"values"`
}

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p.mu.Lock()
	p.lastAuth = q
	deny, acct := p.deny, p.account
	p.mu.Unlock()
	redirect := q.Get("redirect_uri")
	if q.Get("client_id") != ClientID || q.Get("response_type") != "code" || redirect == "" ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	values := map[string]string{"state": q.Get("state")}
	if deny {
		values["error"] = "access_denied"
	} else {
		code := randomValue()
		p.mu.Lock()
		p.grants[code] = grant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirectURI: redirect,
			scope: q.Get("scope"), responseMode: q.Get("response_mode"), maxAge: q.Get("max_age"), account: acct}
		p.mu.Unlock()
		values["code"] = code
	}
	if q.Get("response_mode") == "form_post" {
		writeJSON(w, http.StatusOK, FormPost{Action: redirect, Values: values})
		return
	}
	u, _ := url.Parse(redirect)
	rq := u.Query()
	for k, v := range values {
		rq.Set(k, v)
	}
	u.RawQuery = rq.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func randomValue() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// checkClient does a check of the client authentication of a token request.
func (p *Provider) checkClient(r *http.Request) bool {
	p.mu.Lock()
	method, pub, team, kid, iss := p.clientAuth, p.appleKey, p.appleTeamID, p.appleKeyID, p.issuer
	p.mu.Unlock()
	switch method {
	case "basic":
		id, secret, ok := r.BasicAuth()
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
		return ok && id == ClientID && secret == ClientSecret
	case "post":
		return r.PostForm.Get("client_id") == ClientID && r.PostForm.Get("client_secret") == ClientSecret
	case "apple":
		if r.PostForm.Get("client_id") != ClientID {
			return false
		}
		cause := checkAppleSecret(r.PostForm.Get("client_secret"), pub, team, kid, iss)
		p.mu.Lock()
		p.appleSecretErr = cause
		p.mu.Unlock()
		return cause == ""
	}
	return false
}

// checkAppleSecret examines a client secret JWT of Sign in with Apple. It returns
// the cause of a refusal, or an empty string.
func checkAppleSecret(raw string, pub *ecdsa.PublicKey, team, kid, aud string) string {
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return "not an ES256 JWS"
	}
	if len(tok.Headers) != 1 || tok.Headers[0].KeyID != kid {
		return "incorrect key ID"
	}
	var c jwt.Claims
	if err := tok.Claims(pub, &c); err != nil {
		return "incorrect signature"
	}
	if err := c.Validate(jwt.Expected{Issuer: team, Subject: ClientID, AnyAudience: jwt.Audience{aud}, Time: time.Now()}); err != nil {
		return "incorrect claims: " + err.Error()
	}
	if c.Expiry == nil || c.Expiry.Time().After(time.Now().Add(180*24*time.Hour)) {
		return "incorrect expiry"
	}
	return ""
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	p.mu.Lock()
	p.lastToken = r.PostForm
	p.tokenRequests++
	p.mu.Unlock()
	if !p.checkClient(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	code := r.PostForm.Get("code")
	p.mu.Lock()
	g, ok := p.grants[code]
	delete(p.grants, code)
	iss, tamper, signKey := p.issuer, p.tamper, p.key
	if p.wrongKey {
		signKey = p.other
	}
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != g.redirectURI ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	access := randomValue()
	p.mu.Lock()
	p.tokens[access] = g.account
	p.mu.Unlock()
	resp := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 3600}
	if strings.Contains(" "+g.scope+" ", " openid ") {
		now := time.Now()
		claims := map[string]any{
			"iss": strings.ReplaceAll(iss, "{tenantid}", tenantOf(g.account)), "sub": g.account.Subject, "aud": ClientID,
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}
		if g.nonce != "" {
			claims["nonce"] = g.nonce
		}
		// The provider signs in the person again for max_age. A claim auth_time of
		// the account replaces the value.
		if g.maxAge != "" {
			claims["auth_time"] = now.Unix()
		}
		for k, v := range g.account.Claims {
			claims[k] = v
		}
		if tamper != nil {
			tamper(claims)
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: signKey, KeyID: p.kid}},
			(&jose.SignerOptions{}).WithType("JWT"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		idToken, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp["id_token"] = idToken
	}
	writeJSON(w, http.StatusOK, resp)
}

// tenantOf returns the claim tid of the account, for a multi-tenant issuer.
func tenantOf(a Account) string {
	tid, _ := a.Claims["tid"].(string)
	return tid
}

// accountOf returns the account of the access token of the request.
func (p *Provider) accountOf(r *http.Request) (Account, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return Account{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.tokens[token]
	return a, ok
}

func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.lastUserinfo = r.URL.Query()
	p.mu.Unlock()
	a, ok := p.accountOf(r)
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	out := map[string]any{"sub": a.Subject}
	for k, v := range a.Claims {
		out[k] = v
	}
	writeJSON(w, http.StatusOK, out)
}

func (p *Provider) emails(w http.ResponseWriter, r *http.Request) {
	a, ok := p.accountOf(r)
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	list := a.Emails
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, list)
}
