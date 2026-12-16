package oidc

import (
	"net/http"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/session"
)

// supportedScopes are the scopes of the discovery document.
var supportedScopes = []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopeOfflineAccess}

// authMethods are the client authentication methods of the token endpoint and of
// the revocation endpoint.
var authMethods = []oidc.AuthMethod{oidc.AuthMethodNone, oidc.AuthMethodBasic, oidc.AuthMethodPost, oidc.AuthMethodPrivateKeyJWT}

// discovery writes the OIDC Discovery document. The RFC 8414 metadata endpoint
// gives the same document.
func (p *Provider) discovery(w http.ResponseWriter, r *http.Request) {
	t := tenantOf(w, r)
	if t == nil {
		return
	}
	cfg := &oidc.DiscoveryConfiguration{
		Issuer:                 t.Issuer,
		AuthorizationEndpoint:  endpoint(t, pathAuthorize),
		TokenEndpoint:          endpoint(t, pathToken),
		UserinfoEndpoint:       endpoint(t, pathUserinfo),
		RevocationEndpoint:     endpoint(t, pathRevoke),
		EndSessionEndpoint:     endpoint(t, pathEndSession),
		JwksURI:                endpoint(t, pathJWKS),
		ScopesSupported:        supportedScopes,
		ResponseTypesSupported: []string{string(oidc.ResponseTypeCode)},
		ResponseModesSupported: []string{"query"},
		AuthorizationResponseIssParameterSupported: true,
		GrantTypesSupported: []oidc.GrantType{
			oidc.GrantTypeCode, oidc.GrantTypeRefreshToken, oidc.GrantTypeClientCredentials,
		},
		SubjectTypesSupported:                           []string{"public"},
		IDTokenSigningAlgValuesSupported:                keys.AlgorithmNames(),
		TokenEndpointAuthMethodsSupported:               authMethods,
		TokenEndpointAuthSigningAlgValuesSupported:      assertionAlgNames(),
		RevocationEndpointAuthMethodsSupported:          authMethods,
		RevocationEndpointAuthSigningAlgValuesSupported: assertionAlgNames(),
		ACRValuesSupported:                              session.SupportedACR,
		ClaimsSupported: []string{
			"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "sid", "email", "email_verified", "name",
		},
		CodeChallengeMethodsSupported: []oidc.CodeChallengeMethod{oidc.CodeChallengeMethodS256},
		RequestParameterSupported:     false,
		RequestURIParameterSupported:  false,
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	httpx.WriteJSON(w, http.StatusOK, cfg)
}

// jwks writes the public keys of the tenant: the next, the current and the
// previous key of each algorithm.
func (p *Provider) jwks(w http.ResponseWriter, r *http.Request) {
	t := tenantOf(w, r)
	if t == nil {
		return
	}
	set, err := p.d.Keys.JWKS(r.Context(), t.ID)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	httpx.WriteJSON(w, http.StatusOK, set)
}
