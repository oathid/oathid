package connectors

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/oathid/oathid/ext/social"
	"github.com/oathid/oathid/module"
)

func init() {
	module.Register(module.SocialProviderV1, module.Info[social.Provider]{
		ID:      SocialOIDC,
		CoreAPI: module.CoreAPIv1_1,
		New:     func(module.Context) (social.Provider, error) { return newOIDC(), nil },
	})
}

// oidcProvider is the module social.oidc.
type oidcProvider struct {
	cache *cache
	now   func() time.Time

	mu sync.Mutex
	// missing holds the discovery URLs of the connections with configured
	// endpoints that have no discovery document, until a time.
	missing map[string]time.Time
}

func newOIDC() *oidcProvider {
	return &oidcProvider{cache: newCache(), now: time.Now, missing: map[string]time.Time{}}
}

// missingTTL is the time before the module reads again a discovery document that
// it did not get, for a connection with configured endpoints.
const missingTTL = 5 * time.Minute

// idTokenAlgs are the signature algorithms that the module accepts for an ID token.
var idTokenAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
}

// clockSkew is the permitted difference between the clock of the provider and the
// clock of OathID.
const clockSkew = time.Minute

// endpoints are the endpoints of an OpenID Connect provider.
type endpoints struct {
	// Issuer is the issuer of the discovery document, or the issuer of the
	// configuration without discovery.
	Issuer        string `json:"issuer"`
	Authorization string `json:"authorization_endpoint"`
	Token         string `json:"token_endpoint"`
	Userinfo      string `json:"userinfo_endpoint"`
	JWKS          string `json:"jwks_uri"`
}

// endpoints returns the endpoints from the configuration, or from the discovery
// document of the issuer (OpenID Connect Discovery 1.0). The values of the
// configuration replace the values of the discovery document.
func (p *oidcProvider) endpoints(ctx context.Context, c social.Connection, cfg SocialConfig) (endpoints, error) {
	if cfg.Issuer == "" {
		return endpoints{}, errors.New("social: the connection has no issuer")
	}
	ep := endpoints{Issuer: cfg.Issuer}
	// A connection with an authorization endpoint and a token endpoint does not need
	// the discovery document. The module still reads it for the key set, if the
	// issuer has one. Only an issuer without a document (errNoDocument) gives a
	// connection without a key set. Each other failure stops the sign-in. Thus a
	// temporary failure cannot stop the check of the signature.
	configured := cfg.AuthorizationEndpoint != "" && cfg.TokenEndpoint != ""
	doc, err := p.discover(ctx, c, cfg, configured)
	switch {
	case err == nil:
		ep = doc
	case !configured || !errors.Is(err, errNoDocument):
		return endpoints{}, err
	}
	if cfg.AuthorizationEndpoint != "" {
		ep.Authorization = cfg.AuthorizationEndpoint
	}
	if cfg.TokenEndpoint != "" {
		ep.Token = cfg.TokenEndpoint
	}
	if cfg.UserinfoEndpoint != "" {
		ep.Userinfo = cfg.UserinfoEndpoint
	}
	if cfg.JWKSURI != "" {
		ep.JWKS = cfg.JWKSURI
	}
	if ep.Authorization == "" || ep.Token == "" {
		return endpoints{}, errors.New("social: the provider has no authorization endpoint or no token endpoint")
	}
	return ep, nil
}

// errNoDocument tells that the issuer has no discovery document: the discovery URL
// gives 404 or 410.
var errNoDocument = errors.New("social: discovery: no document")

// discover reads the discovery document of the issuer (OpenID Connect Discovery
// 1.0). If optional is true and the issuer has no document (errNoDocument), the
// module does not read the document again for missingTTL. Thus a provider without a
// discovery document does not slow each sign-in.
func (p *oidcProvider) discover(ctx context.Context, c social.Connection, cfg SocialConfig, optional bool) (endpoints, error) {
	u := strings.TrimRight(cfg.Issuer, "/") + "/.well-known/openid-configuration"
	if optional {
		p.mu.Lock()
		until := p.missing[u]
		p.mu.Unlock()
		if p.now().Before(until) {
			return endpoints{}, errNoDocument
		}
	}
	raw, _, err := p.cache.get(ctx, c.HTTPClient, u, cacheTTL)
	var status statusError
	if errors.As(err, &status) && (status == http.StatusNotFound || status == http.StatusGone) {
		if optional {
			p.mu.Lock()
			if len(p.missing) >= maxCacheEntries {
				clear(p.missing)
			}
			p.missing[u] = p.now().Add(missingTTL)
			p.mu.Unlock()
		}
		return endpoints{}, errNoDocument
	}
	if err != nil {
		return endpoints{}, fmt.Errorf("social: discovery: %w", err)
	}
	var ep endpoints
	if err := json.Unmarshal(raw, &ep); err != nil {
		return endpoints{}, errors.New("social: discovery: the document is not valid")
	}
	// The issuer of the document must be the issuer of the connection (OpenID
	// Connect Discovery 1.0, section 4.3). A multi-tenant issuer has the placeholder
	// {tenantid}.
	if ep.Issuer != cfg.Issuer && !(cfg.TenantIssuer && strings.Contains(ep.Issuer, "{tenantid}")) {
		return endpoints{}, errors.New("social: discovery: the issuer of the document is not the issuer of the connection")
	}
	return ep, nil
}

// withOpenID returns the scopes with the scope openid.
func withOpenID(scopes []string) []string {
	for _, s := range scopes {
		if s == "openid" {
			return scopes
		}
	}
	return append([]string{"openid"}, scopes...)
}

// AuthorizationURL returns the authorization request with the state, the nonce and
// the PKCE code challenge.
func (p *oidcProvider) AuthorizationURL(ctx context.Context, c social.Connection, s social.Start) (string, error) {
	cfg, err := parseConfig(c.Config)
	if err != nil {
		return "", err
	}
	ep, err := p.endpoints(ctx, c, cfg)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(ep.Authorization)
	if err != nil {
		return "", errors.New("social: the authorization endpoint is not a valid URL")
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", s.RedirectURI)
	q.Set("scope", strings.Join(withOpenID(cfg.Scopes), " "))
	q.Set("state", s.State)
	q.Set("nonce", s.Nonce)
	q.Set("code_challenge", s.CodeChallenge)
	q.Set("code_challenge_method", "S256")
	if cfg.ResponseMode != "" {
		q.Set("response_mode", cfg.ResponseMode)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// Complete sends the code to the token endpoint, examines the ID token and returns
// the account.
func (p *oidcProvider) Complete(ctx context.Context, c social.Connection, cp social.Completion) (social.Account, error) {
	cfg, err := parseConfig(c.Config)
	if err != nil {
		return social.Account{}, err
	}
	ep, err := p.endpoints(ctx, c, cfg)
	if err != nil {
		return social.Account{}, err
	}
	secret := cfg.ClientSecret
	if cfg.Apple != nil {
		if secret, err = appleClientSecret(cfg, p.now()); err != nil {
			return social.Account{}, err
		}
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {cp.Code}, "redirect_uri": {cp.RedirectURI},
		"code_verifier": {cp.CodeVerifier},
	}
	tok, err := tokenRequest(ctx, c.HTTPClient, ep.Token, form, cfg, secret)
	if err != nil {
		return social.Account{}, err
	}
	rawID, _ := tok["id_token"].(string)
	if rawID == "" {
		return social.Account{}, errors.New("social: the token response has no ID token")
	}
	claims, err := p.verifyIDToken(ctx, c, cfg, ep, rawID, cp.Nonce)
	if err != nil {
		return social.Account{}, err
	}
	sub, ok := subjectOf(claims["sub"])
	if !ok {
		return social.Account{}, errors.New("social: the ID token has no valid subject")
	}
	// Some providers give the email address only at the userinfo endpoint.
	access, _ := tok["access_token"].(string)
	if _, has := claims["email"]; !has && ep.Userinfo != "" && access != "" {
		var info map[string]any
		if err := getJSON(ctx, c.HTTPClient, ep.Userinfo, access, nil, &info); err != nil {
			return social.Account{}, fmt.Errorf("social: userinfo: %w", err)
		}
		// OpenID Connect Core 1.0, section 5.3.2: the subject of the userinfo
		// response must be the subject of the ID token.
		if s, ok := subjectOf(info["sub"]); !ok || s != sub {
			return social.Account{}, errors.New("social: userinfo: the subject is not the subject of the ID token")
		}
		for k, v := range info {
			if _, exists := claims[k]; !exists {
				claims[k] = v
			}
		}
	}
	setEmailVerified(claims, cfg)
	return social.Account{Subject: sub, Claims: claims}, nil
}

// verifyIDToken examines the ID token (OpenID Connect Core 1.0, section 3.1.3.7)
// and returns its claims.
func (p *oidcProvider) verifyIDToken(ctx context.Context, c social.Connection, cfg SocialConfig, ep endpoints, raw, nonce string) (map[string]any, error) {
	tok, err := jwt.ParseSigned(raw, idTokenAlgs)
	if err != nil {
		return nil, errors.New("social: the ID token is not a valid JWS")
	}
	var claims map[string]any
	var std jwt.Claims
	if ep.JWKS == "" {
		// Item 6 of section 3.1.3.7: the module received the ID token directly from
		// the token endpoint through TLS. Then the TLS server validation can replace
		// the check of the signature. Only a connection with configured endpoints, for
		// an issuer without a discovery document, uses this rule. Without TLS (an http
		// token endpoint in the dev role), the key set is necessary.
		if !strings.HasPrefix(ep.Token, "https://") {
			return nil, errors.New("social: the provider has no key set, and the token endpoint does not use TLS")
		}
		if err := tok.UnsafeClaimsWithoutVerification(&claims, &std); err != nil {
			return nil, errors.New("social: the claims of the ID token are not valid")
		}
	} else if claims, std, err = p.verifySignature(ctx, c, ep.JWKS, tok); err != nil {
		return nil, err
	}
	if !p.issuerOK(cfg, ep, std.Issuer, claims) {
		return nil, errors.New("social: the issuer of the ID token is not correct")
	}
	if !std.Audience.Contains(cfg.ClientID) {
		return nil, errors.New("social: the audience of the ID token is not correct")
	}
	if azp, has := claims["azp"]; (has || len(std.Audience) > 1) && azp != cfg.ClientID {
		return nil, errors.New("social: the authorized party of the ID token is not correct")
	}
	if std.Expiry == nil {
		return nil, errors.New("social: the ID token has no expiry time")
	}
	if err := std.ValidateWithLeeway(jwt.Expected{Time: p.now()}, clockSkew); err != nil {
		return nil, errors.New("social: the ID token is expired or not valid yet")
	}
	got, _ := claims["nonce"].(string)
	if nonce == "" || subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return nil, errors.New("social: the nonce of the ID token is not correct")
	}
	return claims, nil
}

// issuerOK tells if iss is the issuer of the connection.
func (p *oidcProvider) issuerOK(cfg SocialConfig, ep endpoints, iss string, claims map[string]any) bool {
	if iss == "" {
		return false
	}
	if iss == cfg.Issuer {
		return true
	}
	for _, a := range cfg.IssuerAliases {
		if iss == a {
			return true
		}
	}
	if cfg.TenantIssuer && strings.Contains(ep.Issuer, "{tenantid}") {
		tid, _ := claims["tid"].(string)
		if tid == "" || strings.ContainsAny(tid, "/?#{}") {
			return false
		}
		return iss == strings.Replace(ep.Issuer, "{tenantid}", tid, 1)
	}
	return false
}

// keyRefresh is the minimum age of the cached key set before the module reads it
// again for an unknown key.
const keyRefresh = time.Minute

// verifySignature examines the signature of the ID token with the key set of the
// provider. For an unknown key, it reads the key set again, a maximum of one time
// each keyRefresh.
func (p *oidcProvider) verifySignature(ctx context.Context, c social.Connection, jwksURI string, tok *jwt.JSONWebToken) (map[string]any, jwt.Claims, error) {
	if len(tok.Headers) != 1 {
		return nil, jwt.Claims{}, errors.New("social: the ID token must have one signature")
	}
	h := tok.Headers[0]
	maxAge := cacheTTL
	for attempt := 0; attempt < 2; attempt++ {
		raw, at, err := p.cache.get(ctx, c.HTTPClient, jwksURI, maxAge)
		if err != nil {
			return nil, jwt.Claims{}, fmt.Errorf("social: key set: %w", err)
		}
		var set jose.JSONWebKeySet
		if err := json.Unmarshal(raw, &set); err != nil {
			return nil, jwt.Claims{}, errors.New("social: key set: the document is not valid")
		}
		keys := set.Keys
		if h.KeyID != "" {
			keys = set.Key(h.KeyID)
		}
		for _, k := range keys {
			if k.Use == "enc" || k.Key == nil {
				continue
			}
			if k.Algorithm != "" && k.Algorithm != h.Algorithm {
				continue
			}
			var claims map[string]any
			var std jwt.Claims
			if err := tok.Claims(k.Public().Key, &claims, &std); err == nil {
				return claims, std, nil
			}
		}
		// The provider can have a new key: read the key set again, if the copy is
		// old enough.
		if p.now().Sub(at) < keyRefresh {
			break
		}
		maxAge = 0
	}
	return nil, jwt.Claims{}, errors.New("social: the signature of the ID token is not valid")
}

// ParseApplePrivateKey reads the private key of the client secret JWT of Sign in
// with Apple: a P-256 key in the PKCS #8 PEM format (the .p8 file of Apple).
func ParseApplePrivateKey(text string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(text)))
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("the key is not a PEM block of the type PRIVATE KEY")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("the key is not a valid PKCS #8 key")
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("the key is not a P-256 key")
	}
	return ec, nil
}

// appleSecretLifetime is the lifetime of a client secret JWT. Apple permits a
// maximum of six months. The module makes a new secret for each token request.
const appleSecretLifetime = 5 * time.Minute

// appleClientSecret makes the client secret JWT of Sign in with Apple: ES256, with
// the key ID in the header, the team ID as the issuer, the client ID as the
// subject and the issuer of the connection as the audience.
func appleClientSecret(cfg SocialConfig, now time.Time) (string, error) {
	key, err := ParseApplePrivateKey(cfg.Apple.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("social: apple: %w", err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256,
		Key: jose.JSONWebKey{Key: key, KeyID: cfg.Apple.KeyID, Algorithm: string(jose.ES256)}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", errors.New("social: apple: cannot make the signer")
	}
	claims := jwt.Claims{
		Issuer: cfg.Apple.TeamID, Subject: cfg.ClientID, Audience: jwt.Audience{cfg.Issuer},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(appleSecretLifetime)),
	}
	s, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		return "", errors.New("social: apple: cannot sign the client secret")
	}
	return s, nil
}
