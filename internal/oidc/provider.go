// Package oidc is the OAuth 2.1 and OpenID Connect provider of all tenants. It
// uses zitadel/oidc for the protocol types, the parse of requests, the client
// assertion checks and the discovery document. It signs the tokens with the keys
// of each tenant.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/schema"

	"github.com/oathid/oathid/internal/flow"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// FlowStarter starts the browser flows of the OAuth endpoints. For the authorize
// endpoint: without a session, it starts a sign_in flow. StartConsentFlow starts the
// sign_in flow at the consent step, for a person with a session. For a session that
// does not satisfy the request, StartStepUpFlow starts a step_up flow. CanStepUp
// tells if the person of a session can get an ACR value in a step_up flow. For the
// end session endpoint, StartLogoutFlow starts a logout flow. The flow module
// implements it.
type FlowStarter interface {
	StartAuthorizeFlow(w http.ResponseWriter, r *http.Request, t *store.Tenant, c *store.Client, returnTo string, consent *flow.ConsentRequest) (string, error)
	StartConsentFlow(w http.ResponseWriter, r *http.Request, t *store.Tenant, c *store.Client, s *store.Session, returnTo string, consent flow.ConsentRequest) (string, error)
	StartStepUpFlow(w http.ResponseWriter, r *http.Request, t *store.Tenant, c *store.Client, s *store.Session, returnTo string) (string, error)
	CanStepUp(ctx context.Context, t *store.Tenant, s *store.Session, acr string) (bool, error)
	StartLogoutFlow(w http.ResponseWriter, r *http.Request, t *store.Tenant, c *store.Client, req flow.LogoutRequest) (string, error)
}

// Deps are the dependencies of the provider.
type Deps struct {
	Store    *store.Store
	Tenants  *tenant.Resolver
	Sessions *session.Manager
	Keys     *keys.Manager
	Risk     *risk.Engine
	Hooks    *hooks.Client
	Flows    FlowStarter
	// RateLimit is the rate limit of the authorize, token, userinfo, revocation and
	// end session endpoints, for each tenant and client address. Nil means no limit.
	RateLimit *httpx.RateLimiter
}

// Provider is the OAuth and OIDC provider of all tenants.
type Provider struct {
	d       Deps
	decoder *schema.Decoder
	now     func() time.Time
}

// The paths of the endpoints, relative to the issuer of the tenant.
const (
	pathDiscovery  = "/.well-known/openid-configuration"
	pathASMetadata = "/.well-known/oauth-authorization-server"
	pathJWKS       = "/oauth2/jwks"
	pathAuthorize  = "/oauth2/authorize"
	pathToken      = "/oauth2/token"
	pathUserinfo   = "/oauth2/userinfo"
	pathRevoke     = "/oauth2/revoke"
	pathEndSession = "/oauth2/end_session"
)

// The limits of the provider.
const (
	codeTTL = 60 * time.Second
	// usedCodeTTL is the time after an exchange in which the same code revokes
	// the session of the code (RFC 6749, section 4.1.2).
	usedCodeTTL = 10 * time.Minute
	maxFormBody = 64 << 10
	maxParamLen = 4096
)

// New makes the provider.
func New(d Deps) (*Provider, error) {
	if d.Store == nil || d.Sessions == nil || d.Keys == nil {
		return nil, errors.New("oidc: the store, the session manager and the key manager are necessary")
	}
	dec := schema.NewDecoder()
	dec.IgnoreUnknownKeys(true)
	return &Provider{d: d, decoder: dec, now: time.Now}, nil
}

// Routes mounts the OAuth and OIDC endpoints on r.
func (p *Provider) Routes(r chi.Router) {
	r.Get(pathDiscovery, p.discovery)
	r.Get(pathASMetadata, p.discovery)
	r.Get(pathJWKS, p.jwks)
	r.Get(pathAppleAssociation, p.appleAppSiteAssociation)
	r.Get(pathAssetLinks, p.assetLinks)
	// Discovery, JWKS and the association files have no rate limit: clients keep them in a cache. The other
	// endpoints share the oauth limit. Authorize and end_session can make flow rows
	// without authentication. Their refusal is a problem, as their other direct
	// errors. The refusal of token, userinfo and revoke is an OAuth error.
	browser := r.With(p.d.RateLimit.Middleware(tenant.RateKey, nil))
	browser.Get(pathAuthorize, p.authorize)
	browser.Post(pathAuthorize, p.authorizePost)
	browser.Get(pathEndSession, p.endSession)
	browser.Post(pathEndSession, p.endSession)
	limited := r.With(p.d.RateLimit.Middleware(tenant.RateKey, oauthRateLimited))
	limited.Post(pathToken, p.token)
	limited.Get(pathUserinfo, p.userinfo)
	limited.Post(pathUserinfo, p.userinfo)
	limited.Post(pathRevoke, p.revoke)
	// The CORS middleware answers the preflight requests. These routes let the
	// preflight requests get to it.
	for _, path := range []string{pathDiscovery, pathASMetadata, pathJWKS, pathToken, pathUserinfo, pathRevoke} {
		r.Options(path, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	}
}

// IssueNativeCode issues an authorization code for a native flow. It stores an
// auth request that is done, in the transaction of q. The token endpoint exchanges
// the code with the PKCE verifier.
func (p *Provider) IssueNativeCode(ctx context.Context, q *store.Q, t *store.Tenant, c *store.Client, s *store.Session, a flow.NativeAuth) (string, error) {
	if t == nil || c == nil || s == nil {
		return "", errors.New("oidc: the tenant, the client and the session are necessary")
	}
	if !c.FirstParty {
		return "", httpx.E(httpx.ErrFirstPartyRequired, "")
	}
	method := a.CodeChallengeMethod
	if method == "" {
		method = string(oidc.CodeChallengeMethodS256)
	}
	if method != string(oidc.CodeChallengeMethodS256) || !validChallenge(a.CodeChallenge) {
		return "", httpx.E(httpx.ErrPKCERequired, "")
	}
	if a.RedirectURI != "" && !slices.Contains(c.RedirectURIs, a.RedirectURI) {
		return "", httpx.Invalid(httpx.FieldError{Pointer: "/redirect_uri", Code: "invalid_redirect_uri",
			Detail: "the redirect URI is not a redirect URI of the client"})
	}
	scopes, ok := grantScopes(c, strings.Fields(a.Scope))
	if !ok {
		return "", httpx.Invalid(httpx.FieldError{Pointer: "/scope", Code: "invalid_scope",
			Detail: "the client does not have one of the scopes"})
	}
	code, err := p.issueCode(ctx, q, t, c, s, codeParams{
		RedirectURI: a.RedirectURI, Scopes: scopes, State: a.State, Nonce: a.Nonce, Challenge: a.CodeChallenge,
		FirstParty: true,
	})
	var ce *codeClientError
	if errors.As(err, &ce) {
		// The client changed after the read of the client by the flow.
		switch ce.cause {
		case codeFirstParty:
			return "", httpx.E(httpx.ErrFirstPartyRequired, "")
		case codeRedirectGone:
			return "", httpx.Invalid(httpx.FieldError{Pointer: "/redirect_uri", Code: "invalid_redirect_uri",
				Detail: "the redirect URI is not a redirect URI of the client"})
		case codeScopesNotKnown:
			return "", httpx.Invalid(httpx.FieldError{Pointer: "/scope", Code: "invalid_scope",
				Detail: "the client does not have one of the scopes"})
		default:
			return "", httpx.E(httpx.ErrInvalidClient, "the client changed: start a new sign-in")
		}
	}
	return code, err
}

// ---- Helpers

// tenantOf returns the tenant of the request. If the request has no tenant, it
// writes the not_found problem and returns nil.
func tenantOf(w http.ResponseWriter, r *http.Request) *store.Tenant {
	t := tenant.FromContext(r.Context())
	if t == nil {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrNotFound, "no tenant for this host"))
	}
	return t
}

// endpoint returns the URL of an endpoint of the tenant.
func endpoint(t *store.Tenant, path string) string {
	return strings.TrimRight(t.Issuer, "/") + path
}

// grantScopes returns the requested scopes that the client has, without
// duplicates. No requested scope means "openid". It returns false if the result
// is empty.
func grantScopes(c *store.Client, requested []string) ([]string, bool) {
	if len(requested) == 0 {
		requested = []string{oidc.ScopeOpenID}
	}
	out := clientScopes(c, requested)
	return out, len(out) > 0
}

// clientScopes returns the scopes that the client has at this time, in the
// sequence of scopes and without duplicates. The scope offline_access is permitted
// only with the grant refresh_token. An administrator can remove a scope from a
// client after the issue of a code, a refresh token or an access token. Each
// operation that uses a stored grant calls this function. Thus a scope that the
// client does not have gives no token and no claim.
func clientScopes(c *store.Client, scopes []string) []string {
	return c.KeepScopes(scopes)
}

// validChallenge tells if v is a valid S256 code challenge or code verifier: 43
// to 128 characters of the unreserved set of RFC 7636.
func validChallenge(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for _, r := range v {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.', r == '_', r == '~':
		default:
			return false
		}
	}
	return true
}

// singleValues returns an error if a parameter occurs more than one time or is too
// long (RFC 6749 section 3.1).
func singleValues(v url.Values) *oidc.Error {
	for k, vs := range v {
		if len(vs) > 1 {
			return oidc.ErrInvalidRequest().WithDescription("the parameter %s occurs more than one time", k)
		}
		if len(vs) == 1 && len(vs[0]) > maxParamLen {
			return oidc.ErrInvalidRequest().WithDescription("the parameter %s is too long", k)
		}
	}
	return nil
}

// parsePostForm reads a form body with a size limit. It accepts only
// application/x-www-form-urlencoded.
func parsePostForm(w http.ResponseWriter, r *http.Request) error {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return oidc.ErrInvalidRequest().WithDescription("use application/x-www-form-urlencoded")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil {
		return oidc.ErrInvalidRequest().WithDescription("the form body is not valid")
	}
	if e := singleValues(r.PostForm); e != nil {
		return e
	}
	return nil
}

type oauthError struct {
	Error       string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

// writeOAuthError writes an OAuth error response (RFC 6749 section 5.2). An error
// that is not an *oidc.Error becomes server_error, and the log gets the error.
func writeOAuthError(w http.ResponseWriter, r *http.Request, err error) {
	var oe *oidc.Error
	if !errors.As(err, &oe) || oe == nil {
		slog.ErrorContext(r.Context(), "oauth internal error", "err", err, "path", r.URL.Path,
			"trace_id", httpx.TraceID(r.Context()))
		oe = oidc.ErrServerError()
	}
	status := http.StatusBadRequest
	switch oe.ErrorType {
	case oidc.InvalidClient:
		status = http.StatusUnauthorized
		w.Header().Set("WWW-Authenticate", `Basic realm="oathid"`)
	case oidc.ServerError:
		status = http.StatusInternalServerError
	}
	writeNoStore(w, status, oauthError{Error: string(oe.ErrorType), Description: oe.Description})
}

// oauthRateLimited writes the response of the token, revocation and userinfo
// endpoints to a request over the rate limit. The response has status 429 and an
// OAuth error (RFC 6749 section 5.2) with the code rate_limited. Thus OAuth client
// libraries find the member "error". The rate limit sets Retry-After.
func oauthRateLimited(w http.ResponseWriter, _ *http.Request) {
	writeNoStore(w, http.StatusTooManyRequests, oauthError{Error: httpx.ErrRateLimited.Name, Description: httpx.ErrRateLimited.Title})
}

// writeNoStore writes v as JSON with the headers that stop caches.
func writeNoStore(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// redirectWith sends a 302 redirect to target with the parameters added to its
// query.
func redirectWith(w http.ResponseWriter, r *http.Request, target string, params url.Values) {
	u, err := url.Parse(target)
	if err != nil {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "the redirect URI is not valid"))
		return
	}
	q := u.Query()
	for k, vs := range params {
		for _, v := range vs {
			if v != "" {
				q.Set(k, v)
			}
		}
	}
	u.RawQuery = q.Encode()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusFound)
}
