package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// assertionAlgs are the signature algorithms of client assertions.
var assertionAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
}

func assertionAlgNames() []string {
	out := make([]string, len(assertionAlgs))
	for i, a := range assertionAlgs {
		out[i] = string(a)
	}
	return out
}

// The limits of client assertions.
const (
	assertionSkew        = 60 * time.Second
	assertionMaxLifetime = 10 * time.Minute
)

func invalidClient(detail string) *oidc.Error {
	return oidc.ErrInvalidClient().WithDescription("%s", detail)
}

// authenticateClient finds and authenticates the client of a token request or of
// a revocation request. The form must be parsed. The methods are none (a public
// client sends client_id), client_secret_basic, client_secret_post (client_id and
// client_secret in the form body) and private_key_jwt (RFC 7523). A client must
// use the method of its registration. A request with more than one method gets
// invalid_request (RFC 6749, sections 2.3 and 5.2). An empty client_secret is not
// a method: some libraries send it for a public client.
func (p *Provider) authenticateClient(ctx context.Context, r *http.Request, t *store.Tenant) (*store.Client, error) {
	// RFC 6749, section 2.3.1: the client secret must not be in the request URI.
	if r.URL.Query().Has("client_secret") {
		return nil, oidc.ErrInvalidRequest().WithDescription("send client_secret in the form body, not in the URL")
	}
	form := r.PostForm
	clientID := form.Get("client_id")
	secret := ""
	assertion := form.Get("client_assertion")
	postSecret := form.Get("client_secret")
	basicID, basicSecret, hasBasic := r.BasicAuth()
	hasPost := postSecret != ""
	methods := 0
	for _, used := range []bool{hasBasic, hasPost, assertion != ""} {
		if used {
			methods++
		}
	}
	if methods > 1 {
		return nil, oidc.ErrInvalidRequest().WithDescription("use only one client authentication method")
	}
	if hasBasic {
		bid, err1 := url.QueryUnescape(basicID)
		bsec, err2 := url.QueryUnescape(basicSecret)
		if err1 != nil || err2 != nil || bid == "" {
			return nil, invalidClient("the basic authorization header is not valid")
		}
		if clientID != "" && clientID != bid {
			return nil, invalidClient("client_id does not match the basic authorization header")
		}
		clientID, secret = bid, bsec
	}
	if hasPost {
		secret = postSecret
	}
	if assertion != "" {
		if form.Get("client_assertion_type") != oidc.ClientAssertionTypeJWTAssertion {
			return nil, oidc.ErrInvalidRequest().WithDescription("client_assertion_type is not supported")
		}
		var claims oidc.JWTTokenRequest
		if _, err := oidc.ParseToken(assertion, &claims); err != nil || claims.Issuer == "" {
			return nil, invalidClient("client_assertion is not valid")
		}
		if clientID != "" && clientID != claims.Issuer {
			return nil, invalidClient("client_id does not match the client assertion")
		}
		clientID = claims.Issuer
	}
	if clientID == "" {
		return nil, invalidClient("the request has no client authentication")
	}
	c, err := p.d.Store.Q().GetClient(ctx, t.ID, clientID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, invalidClient("the client is not known or the authentication failed")
	}
	if err != nil {
		return nil, err
	}
	switch c.TokenEndpointAuthMethod {
	case string(oidc.AuthMethodNone):
		if assertion != "" || secret != "" {
			return nil, invalidClient("the client is a public client")
		}
	case string(oidc.AuthMethodBasic):
		if !hasBasic || !secretMatches(c, secret) {
			return nil, invalidClient("the client is not known or the authentication failed")
		}
	case string(oidc.AuthMethodPost):
		if !hasPost || !secretMatches(c, secret) {
			return nil, invalidClient("the client is not known or the authentication failed")
		}
	case string(oidc.AuthMethodPrivateKeyJWT):
		if assertion == "" || p.verifyAssertion(ctx, t, c, assertion) != nil {
			return nil, invalidClient("the client is not known or the authentication failed")
		}
	default:
		return nil, invalidClient("the client authentication method is not supported")
	}
	return c, nil
}

// secretMatches reports if secret is the secret of the client. It compares the
// hashes in constant time.
func secretMatches(c *store.Client, secret string) bool {
	return c.SecretHash != nil && id.Equal(id.HashString(secret), *c.SecretHash)
}

// verifyAssertion verifies a private_key_jwt client assertion with the JWK Set of
// the client. The audience must contain the issuer or the token endpoint.
func (p *Provider) verifyAssertion(ctx context.Context, t *store.Tenant, c *store.Client, assertion string) error {
	if len(c.JWKS) == 0 {
		return errors.New("the client has no JWK Set")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(c.JWKS, &set); err != nil {
		return err
	}
	jws, err := jose.ParseSigned(assertion, assertionAlgs)
	if err != nil || len(jws.Signatures) != 1 {
		return errors.New("the assertion is not a valid JWS")
	}
	kid := jws.Signatures[0].Header.KeyID
	candidates := set.Keys
	if kid != "" {
		candidates = set.Key(kid)
	}
	var payload []byte
	for _, k := range candidates {
		if k.Use == "enc" {
			continue
		}
		if b, err := jws.Verify(k.Public().Key); err == nil {
			payload = b
			break
		}
	}
	if payload == nil {
		return errors.New("the signature of the assertion is not valid")
	}
	var claims oidc.JWTTokenRequest
	if err := json.Unmarshal(payload, &claims); err != nil {
		return err
	}
	if claims.Issuer != c.ID || claims.Subject != c.ID {
		return errors.New("iss and sub must be the client ID")
	}
	if !slices.Contains(claims.Audience, t.Issuer) && !slices.Contains(claims.Audience, endpoint(t, pathToken)) {
		return errors.New("the audience is not the issuer or the token endpoint")
	}
	now := p.now()
	exp := claims.ExpiresAt.AsTime()
	if claims.ExpiresAt == 0 || !now.Before(exp.Add(assertionSkew)) || exp.Sub(now) > assertionMaxLifetime {
		return errors.New("the assertion expired or its lifetime is too long")
	}
	if claims.IssuedAt != 0 && claims.IssuedAt.AsTime().After(now.Add(assertionSkew)) {
		return errors.New("the assertion is from the future")
	}
	// RFC 7523: each assertion has a unique jti. A second use of a jti is a replay.
	var unique struct {
		JTI string `json:"jti"`
	}
	if err := json.Unmarshal(payload, &unique); err != nil || unique.JTI == "" || len(unique.JTI) > 256 {
		return errors.New("the assertion has no valid jti")
	}
	fresh, err := p.d.Store.Q().UseClientAssertion(ctx, t.ID, c.ID, unique.JTI, exp.Add(assertionSkew))
	if err != nil {
		return err
	}
	if !fresh {
		return errors.New("the jti of the assertion was used before")
	}
	return nil
}
