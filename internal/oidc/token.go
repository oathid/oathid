package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/telemetry"
)

// grant holds the values of one token issue.
type grant struct {
	GrantType string
	Client    *store.Client
	Identity  *store.Identity // nil for client_credentials
	SessionID string
	AuthTime  time.Time
	AMR       []string
	ACR       string
	Scopes    []string
	Nonce     string
}

// tokens are the signed tokens of one issue.
type tokens struct {
	AccessToken string
	IDToken     string
	ExpiresIn   time.Duration
}

func invalidGrant(detail string) *oidc.Error {
	return oidc.ErrInvalidGrant().WithDescription("%s", detail)
}

// token is the token endpoint. The grants are authorization_code, refresh_token
// and client_credentials.
func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	t := tenantOf(w, r)
	if t == nil {
		return
	}
	ctx := r.Context()
	if err := parsePostForm(w, r); err != nil {
		writeOAuthError(w, r, err)
		return
	}
	gt := oidc.GrantType(r.PostForm.Get("grant_type"))
	switch gt {
	case "":
		writeOAuthError(w, r, oidc.ErrInvalidRequest().WithDescription("grant_type is missing"))
		return
	case oidc.GrantTypeCode, oidc.GrantTypeRefreshToken, oidc.GrantTypeClientCredentials:
	default:
		writeOAuthError(w, r, oidc.ErrUnsupportedGrantType().WithDescription("the grant type is not supported"))
		return
	}
	c, err := p.authenticateClient(ctx, r, t)
	if err != nil {
		writeOAuthError(w, r, err)
		return
	}
	if !c.HasGrant(string(gt)) {
		writeOAuthError(w, r, oidc.ErrUnauthorizedClient().WithDescription("the client cannot use this grant type"))
		return
	}
	// Release 0.1 has no consent screen: only a first-party client gets the tokens
	// of a person. client_credentials gives no tokens of a person.
	if gt != oidc.GrantTypeClientCredentials && !c.FirstParty {
		writeOAuthError(w, r, oidc.ErrUnauthorizedClient().WithDescription("%s", httpx.ErrConsentNotSupported.Title))
		return
	}
	var resp *oidc.AccessTokenResponse
	switch gt {
	case oidc.GrantTypeCode:
		resp, err = p.codeGrant(ctx, r, t, c)
	case oidc.GrantTypeRefreshToken:
		resp, err = p.refreshGrant(ctx, r, t, c)
	case oidc.GrantTypeClientCredentials:
		resp, err = p.clientCredentialsGrant(ctx, r, t, c)
	}
	if err != nil {
		writeOAuthError(w, r, err)
		return
	}
	writeNoStore(w, http.StatusOK, resp)
	telemetry.TokenIssued(string(gt))
}

// codeGrant exchanges an authorization code. The code is valid one time only: the
// exchange deletes its auth request, also if a check fails.
func (p *Provider) codeGrant(ctx context.Context, r *http.Request, t *store.Tenant, c *store.Client) (*oidc.AccessTokenResponse, error) {
	var req oidc.AccessTokenRequest
	if err := p.decoder.Decode(&req, r.PostForm); err != nil {
		return nil, oidc.ErrInvalidRequest().WithDescription("the token request is not valid")
	}
	if req.Code == "" {
		return nil, oidc.ErrInvalidRequest().WithDescription("code is missing")
	}
	if req.CodeVerifier == "" {
		return nil, oidc.ErrInvalidRequest().WithDescription("code_verifier is missing")
	}
	var ar *store.AuthRequest
	err := p.d.Store.Tx(ctx, func(q *store.Q) error {
		a, err := q.GetAuthRequestByCode(ctx, t.ID, id.Hash(req.Code))
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := q.DeleteAuthRequest(ctx, t.ID, a.ID); errors.Is(err, store.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		ar = a
		return nil
	})
	if err != nil {
		return nil, err
	}
	now := p.now()
	switch {
	case ar == nil:
		return nil, invalidGrant("the code is not valid")
	case !ar.Done || ar.Subject == nil || ar.AuthTime == nil || ar.ClientID != c.ID:
		return nil, invalidGrant("the code is not valid")
	case !now.Before(ar.ExpiresAt):
		return nil, invalidGrant("the code expired")
	case ar.RedirectURI != req.RedirectURI:
		return nil, invalidGrant("redirect_uri is not the redirect URI of the authorization request")
	case ar.CodeChallengeMethod != string(oidc.CodeChallengeMethodS256) || ar.CodeChallenge == "" ||
		!validChallenge(req.CodeVerifier) ||
		!oidc.VerifyCodeChallenge(&oidc.CodeChallenge{Challenge: ar.CodeChallenge, Method: oidc.CodeChallengeMethodS256}, req.CodeVerifier):
		return nil, invalidGrant("the PKCE verification failed")
	}
	sid := ""
	if ar.SessionID != nil {
		sess, err := p.d.Sessions.Active(ctx, t, *ar.SessionID)
		if errors.Is(err, session.ErrNoSession) {
			return nil, invalidGrant("the session is not active")
		}
		if err != nil {
			return nil, err
		}
		sid = sess.ID
	}
	ident, err := activeIdentity(ctx, p.d.Store.Q(), t, *ar.Subject)
	if err != nil {
		return nil, err
	}
	g := grant{
		GrantType: string(oidc.GrantTypeCode), Client: c, Identity: ident, SessionID: sid, AuthTime: *ar.AuthTime,
		AMR: ar.AMR, ACR: ar.ACR, Scopes: ar.Scopes, Nonce: ar.Nonce,
	}
	tk, err := p.sign(ctx, t, g)
	if err != nil {
		return nil, err
	}
	refresh := ""
	if sid != "" && slices.Contains(ar.Scopes, oidc.ScopeOfflineAccess) && c.HasGrant(string(oidc.GrantTypeRefreshToken)) {
		if refresh, err = p.newRefreshToken(ctx, p.d.Store.Q(), t, g); err != nil {
			return nil, err
		}
	}
	return tokenResponse(tk, refresh, g.Scopes), nil
}

// refreshGrant rotates a refresh token. A refresh token that comes back after its
// use revokes the session and all its refresh tokens.
func (p *Provider) refreshGrant(ctx context.Context, r *http.Request, t *store.Tenant, c *store.Client) (*oidc.AccessTokenResponse, error) {
	var req oidc.RefreshTokenRequest
	if err := p.decoder.Decode(&req, r.PostForm); err != nil {
		return nil, oidc.ErrInvalidRequest().WithDescription("the token request is not valid")
	}
	if req.RefreshToken == "" {
		return nil, oidc.ErrInvalidRequest().WithDescription("refresh_token is missing")
	}
	ip := httpx.ClientIP(r)
	var resp *oidc.AccessTokenResponse
	var reused bool
	err := p.d.Store.Tx(ctx, func(q *store.Q) error {
		rt, err := q.GetRefreshTokenByHash(ctx, t.ID, id.Hash(req.RefreshToken))
		if errors.Is(err, store.ErrNotFound) {
			return invalidGrant("the refresh token is not valid")
		}
		if err != nil {
			return err
		}
		if rt.ClientID != c.ID {
			return invalidGrant("the refresh token is not valid")
		}
		var sess *store.Session
		if rt.SessionID != nil {
			sess, err = q.GetSession(ctx, t.ID, *rt.SessionID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		now := p.now().UTC()
		revokedForReuse := rt.RevokedAt != nil && sess != nil && sess.RevokeCause != nil &&
			*sess.RevokeCause == session.CauseRefreshReuse
		if rt.UsedAt != nil || revokedForReuse {
			reused = true
			return p.refreshReuse(ctx, q, t, rt, sess, ip, now)
		}
		if rt.RevokedAt != nil || !now.Before(rt.ExpiresAt) || sess == nil || !sess.Active(now) {
			return invalidGrant("the refresh token is not valid")
		}
		ok, err := q.MarkRefreshTokenUsed(ctx, t.ID, rt.ID, now)
		if err != nil {
			return err
		}
		if !ok {
			reused = true
			return p.refreshReuse(ctx, q, t, rt, sess, ip, now)
		}
		scopes := rt.Scopes
		if len(req.Scopes) > 0 {
			scopes = nil
			for _, s := range req.Scopes {
				if !slices.Contains(rt.Scopes, s) {
					return oidc.ErrInvalidScope().WithDescription("the scope is not a scope of the refresh token")
				}
				if !slices.Contains(scopes, s) {
					scopes = append(scopes, s)
				}
			}
		}
		ident, err := activeIdentity(ctx, q, t, rt.IdentityID)
		if err != nil {
			return err
		}
		g := grant{
			GrantType: string(oidc.GrantTypeRefreshToken), Client: c, Identity: ident, SessionID: sess.ID,
			AuthTime: rt.AuthTime, AMR: rt.AMR, ACR: rt.ACR, Scopes: scopes,
		}
		tk, err := p.sign(ctx, t, g)
		if err != nil {
			return err
		}
		// The new refresh token keeps the scopes of the first one (RFC 6749 section 6).
		g.Scopes = rt.Scopes
		next, err := p.newRefreshToken(ctx, q, t, g)
		if err != nil {
			return err
		}
		resp = tokenResponse(tk, next, scopes)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if reused {
		return nil, invalidGrant("the refresh token is not valid")
	}
	return resp, nil
}

// refreshReuse revokes the session of a refresh token that was used again, with all
// its refresh tokens, and records the risk decision. Call it in a transaction.
func (p *Provider) refreshReuse(ctx context.Context, q *store.Q, t *store.Tenant, rt *store.RefreshToken, sess *store.Session, ip string, now time.Time) error {
	sid := ""
	if sess != nil {
		sid = sess.ID
		if err := p.d.Sessions.Revoke(ctx, q, t.ID, sess, session.CauseRefreshReuse, []string{risk.CauseRefreshReuse}); err != nil {
			return err
		}
	} else if err := q.RevokeClientRefreshTokens(ctx, t.ID, rt.IdentityID, rt.ClientID, now); err != nil {
		return err
	}
	if p.d.Risk == nil {
		return nil
	}
	return p.d.Risk.RefreshReuse(ctx, q, t, risk.Input{IdentityID: rt.IdentityID, SessionID: sid, IP: ip})
}

// clientCredentialsGrant issues an access token to a confidential client for
// itself.
func (p *Provider) clientCredentialsGrant(ctx context.Context, r *http.Request, t *store.Tenant, c *store.Client) (*oidc.AccessTokenResponse, error) {
	if c.Public() {
		return nil, oidc.ErrUnauthorizedClient().WithDescription("a public client cannot use client_credentials")
	}
	var req oidc.ClientCredentialsRequest
	if err := p.decoder.Decode(&req, r.PostForm); err != nil {
		return nil, oidc.ErrInvalidRequest().WithDescription("the token request is not valid")
	}
	var allowed []string
	for _, s := range c.Scopes {
		if !slices.Contains(supportedScopes, s) {
			allowed = append(allowed, s)
		}
	}
	scopes := allowed
	if len(req.Scope) > 0 {
		scopes = nil
		for _, s := range req.Scope {
			if !slices.Contains(allowed, s) {
				return nil, oidc.ErrInvalidScope().WithDescription("the client does not have the requested scopes")
			}
			if !slices.Contains(scopes, s) {
				scopes = append(scopes, s)
			}
		}
	}
	g := grant{GrantType: string(oidc.GrantTypeClientCredentials), Client: c, Scopes: scopes}
	tk, err := p.sign(ctx, t, g)
	if err != nil {
		return nil, err
	}
	return tokenResponse(tk, "", scopes), nil
}

// activeIdentity reads an identity. An identity that does not exist or is not
// active gives invalid_grant.
func activeIdentity(ctx context.Context, q *store.Q, t *store.Tenant, identityID string) (*store.Identity, error) {
	ident, err := q.GetIdentity(ctx, t.ID, identityID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, invalidGrant("the identity does not exist")
	}
	if err != nil {
		return nil, err
	}
	if ident.State != "active" {
		return nil, invalidGrant("the identity is not active")
	}
	return ident, nil
}

// newRefreshToken stores a new refresh token for the grant and returns it. It
// expires at the auth time plus the refresh token lifetime of the tenant.
func (p *Provider) newRefreshToken(ctx context.Context, q *store.Q, t *store.Tenant, g grant) (string, error) {
	expires := g.AuthTime.Add(t.Settings.RefreshTokenTTL())
	if !p.now().Before(expires) {
		return "", nil
	}
	tok := id.Secret(32)
	sid := g.SessionID
	rt := &store.RefreshToken{
		TenantID:   t.ID,
		ID:         id.New(id.Refresh),
		TokenHash:  id.Hash(tok),
		SessionID:  &sid,
		IdentityID: g.Identity.ID,
		ClientID:   g.Client.ID,
		Scopes:     g.Scopes,
		Audience:   []string{t.Issuer},
		AuthTime:   g.AuthTime,
		AMR:        g.AMR,
		ACR:        g.ACR,
		ExpiresAt:  expires,
	}
	if err := q.CreateRefreshToken(ctx, rt); err != nil {
		return "", err
	}
	return tok, nil
}

// signingAlg returns the algorithm of the tokens of the client: the value of its
// field id_token_signed_response_alg, else RS256.
func signingAlg(c *store.Client) (jose.SignatureAlgorithm, error) {
	switch {
	case c.IDTokenAlg == "":
		return keys.DefaultAlg, nil
	case keys.Supported(c.IDTokenAlg):
		return jose.SignatureAlgorithm(c.IDTokenAlg), nil
	}
	return "", fmt.Errorf("oidc: the client %s has the signing algorithm %q, which OathID does not support", c.ID, c.IDTokenAlg)
}

// sign calls the before_token hook and signs the access token (RFC 9068) and, with
// the scope openid, the ID token. The algorithm of the client applies to the two
// tokens.
func (p *Provider) sign(ctx context.Context, t *store.Tenant, g grant) (tokens, error) {
	alg, err := signingAlg(g.Client)
	if err != nil {
		return tokens{}, err
	}
	now := p.now().UTC()
	ttl := t.Settings.AccessTokenTTL()
	at := map[string]any{
		"iss":       t.Issuer,
		"aud":       t.Issuer,
		"iat":       now.Unix(),
		"exp":       now.Add(ttl).Unix(),
		"jti":       id.Secret(16),
		"client_id": g.Client.ID,
		"scope":     strings.Join(g.Scopes, " "),
	}
	subject := ""
	if g.Identity != nil {
		subject = g.Identity.ID
		at["sub"] = subject
		at["auth_time"] = g.AuthTime.Unix()
		at["amr"] = nonNil(g.AMR)
		if g.ACR != "" {
			at["acr"] = g.ACR
		}
		if g.SessionID != "" {
			at["sid"] = g.SessionID
		}
	} else {
		at["sub"] = g.Client.ID
	}
	var extra hooks.TokenResult
	if p.d.Hooks != nil {
		var err error
		extra, err = p.d.Hooks.BeforeToken(ctx, t, hooks.TokenRequest{
			GrantType: g.GrantType, ClientID: g.Client.ID, Subject: subject, SessionID: g.SessionID,
			Scopes: nonNil(g.Scopes), Claims: maps.Clone(at),
		})
		var denied *hooks.ErrDenied
		switch {
		case errors.As(err, &denied):
			desc := denied.Message.Text
			if desc == "" {
				desc = denied.Message.Key
			}
			return tokens{}, oidc.ErrAccessDenied().WithDescription("%s", desc)
		case errors.Is(err, hooks.ErrFailed):
			return tokens{}, oidc.ErrAccessDenied().WithDescription("the token issue is not permitted")
		case err != nil:
			return tokens{}, err
		}
	}
	addMissing(at, extra.AccessTokenClaims)
	accessToken, err := p.d.Keys.Sign(ctx, t.ID, alg, "at+jwt", at)
	if err != nil {
		return tokens{}, err
	}
	out := tokens{AccessToken: accessToken, ExpiresIn: ttl}
	if g.Identity == nil || !slices.Contains(g.Scopes, oidc.ScopeOpenID) {
		return out, nil
	}
	atHash, err := oidc.ClaimHash(accessToken, alg)
	if err != nil {
		return tokens{}, err
	}
	idt := map[string]any{
		"iss":       t.Issuer,
		"sub":       g.Identity.ID,
		"aud":       g.Client.ID,
		"azp":       g.Client.ID,
		"iat":       now.Unix(),
		"exp":       now.Add(ttl).Unix(),
		"auth_time": g.AuthTime.Unix(),
		"amr":       nonNil(g.AMR),
		"at_hash":   atHash,
	}
	if g.ACR != "" {
		idt["acr"] = g.ACR
	}
	if g.SessionID != "" {
		idt["sid"] = g.SessionID
	}
	if g.Nonce != "" {
		idt["nonce"] = g.Nonce
	}
	addMissing(idt, userClaims(g.Identity, g.Scopes))
	addMissing(idt, extra.IDTokenClaims)
	if out.IDToken, err = p.d.Keys.Sign(ctx, t.ID, alg, "JWT", idt); err != nil {
		return tokens{}, err
	}
	return out, nil
}

// userClaims returns the claims of the identity for the scopes: email and
// email_verified for "email", name for "profile".
func userClaims(ident *store.Identity, scopes []string) map[string]any {
	out := map[string]any{}
	var traits map[string]any
	_ = json.Unmarshal(ident.Traits, &traits)
	if slices.Contains(scopes, oidc.ScopeEmail) {
		var email *store.Identifier
		for i := range ident.Identifiers {
			idf := &ident.Identifiers[i]
			if idf.Type != "email" {
				continue
			}
			if email == nil || (idf.Verified && !email.Verified) {
				email = idf
			}
		}
		if email != nil {
			out["email"] = email.Value
			out["email_verified"] = email.Verified
		} else if v, ok := traits["email"].(string); ok && v != "" {
			out["email"] = v
			out["email_verified"] = false
		}
	}
	if slices.Contains(scopes, oidc.ScopeProfile) {
		if v, ok := traits["name"].(string); ok && v != "" {
			out["name"] = v
		}
	}
	return out
}

// addMissing copies the claims of src that dst does not have.
func addMissing(dst, src map[string]any) {
	for k, v := range src {
		if _, ok := dst[k]; !ok {
			dst[k] = v
		}
	}
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func tokenResponse(tk tokens, refresh string, scopes []string) *oidc.AccessTokenResponse {
	return &oidc.AccessTokenResponse{
		AccessToken:  tk.AccessToken,
		TokenType:    oidc.BearerToken,
		ExpiresIn:    uint64(tk.ExpiresIn / time.Second),
		IDToken:      tk.IDToken,
		RefreshToken: refresh,
		Scope:        scopes,
	}
}
