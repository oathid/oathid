package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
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

// codeGrant exchanges an authorization code. The code is valid one time only. If a
// check does not pass, the exchange deletes the auth request of the code. After a
// successful exchange, the auth request stays as a used code for usedCodeTTL.
// The same client can send the code again in that time, with the correct
// redirect_uri and code verifier. Then OathID revokes the session of the code
// with its refresh tokens (RFC 6749, section 4.1.2). Thus the access tokens of
// the code also stop at the userinfo endpoint. A party with only a leaked code
// cannot revoke the session.
func (p *Provider) codeGrant(ctx context.Context, r *http.Request, t *store.Tenant, c *store.Client) (resp *oidc.AccessTokenResponse, err error) {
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
	var refusal error
	now := p.now()
	err = p.d.Store.Tx(ctx, func(q *store.Q) error {
		a, err := q.GetAuthRequestByCode(ctx, t.ID, id.Hash(req.Code))
		if errors.Is(err, store.ErrNotFound) {
			refusal = invalidGrant("the code is not valid")
			return nil
		}
		if err != nil {
			return err
		}
		if !a.Done {
			// A used code. Only the client of the code with its verifier can make
			// the revocation, and only in the time of the used code.
			refusal = invalidGrant("the code is not valid")
			if now.Before(a.ExpiresAt) && codeCheck(a, c, req) == nil {
				return p.codeReuse(ctx, q, t, a, httpx.ClientIP(r))
			}
			return nil
		}
		if !now.Before(a.ExpiresAt) {
			refusal = invalidGrant("the code expired")
		} else if e := codeCheck(a, c, req); e != nil {
			refusal = e
		} else if a.RedirectURI != "" && !slices.Contains(c.RedirectURIs, a.RedirectURI) {
			// An administrator removed the redirect URI after the issue of the code.
			// A native code without a redirect URI does not use this check.
			refusal = invalidGrant("the redirect URI of the code is not a redirect URI of the client")
		}
		if refusal != nil {
			// The code is valid one time only, also after a check that did not pass.
			if err := q.DeleteAuthRequest(ctx, t.ID, a.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			return nil
		}
		ok, err := q.MarkAuthRequestUsed(ctx, t.ID, a.ID, now.UTC().Add(usedCodeTTL))
		if err != nil {
			return err
		}
		if !ok {
			// The row lock makes this impossible. Refuse without a revocation.
			refusal = invalidGrant("the code is not valid")
			return nil
		}
		ar = a
		return nil
	})
	if err != nil {
		return nil, err
	}
	if refusal != nil {
		return nil, refusal
	}
	// Without tokens, the code is not a used code: delete its auth request. Do
	// this also if the client closed the connection.
	defer func() {
		if resp != nil {
			return
		}
		dctx := context.WithoutCancel(ctx)
		if derr := p.d.Store.Q().DeleteAuthRequest(dctx, t.ID, ar.ID); derr != nil && !errors.Is(derr, store.ErrNotFound) {
			slog.WarnContext(dctx, "token: delete the auth request", "err", derr, "trace_id", httpx.TraceID(dctx))
		}
	}()
	sid := ""
	if ar.SessionID != nil {
		sid = *ar.SessionID
	}
	// The checks, the signature and the issue of the refresh token run with the
	// locks of lockGrant. Thus a revocation of the client or of the session sees the
	// new refresh token, and a change of the client applies to the checks.
	var g grant
	var tk tokens
	refresh := ""
	err = p.d.Store.Tx(ctx, func(q *store.Q) error {
		runTestHook("code.before_lock")
		lc, s, err := lockGrant(ctx, q, t, c, sid)
		if err != nil {
			return err
		}
		runTestHook("code.locked")
		if sid != "" && (s == nil || !s.Active(p.now())) {
			return invalidGrant("the session is not active")
		}
		// An administrator can remove the redirect URI after the issue of the code.
		// A native code without a redirect URI does not use this check.
		if ar.RedirectURI != "" && !slices.Contains(lc.RedirectURIs, ar.RedirectURI) {
			return invalidGrant("the redirect URI of the code is not a redirect URI of the client")
		}
		ident, err := activeIdentity(ctx, q, t, *ar.Subject)
		if err != nil {
			return err
		}
		// An administrator can remove scopes from the client after the issue of the
		// code. The tokens get only the scopes that the client has at this time. A
		// new authorization request gets the same scopes.
		scopes := clientScopes(lc, ar.Scopes)
		if len(scopes) == 0 {
			return invalidGrant("the client does not have the scopes of the code")
		}
		// The person can revoke the consent after the issue of the code.
		if _, err := consentFor(ctx, q, t, lc, ident.ID, scopes, ar.CreatedAt); err != nil {
			return err
		}
		g = grant{
			GrantType: string(oidc.GrantTypeCode), Client: lc, Identity: ident, SessionID: sid, AuthTime: *ar.AuthTime,
			AMR: ar.AMR, ACR: ar.ACR, Scopes: scopes, Nonce: ar.Nonce,
		}
		if tk, err = p.sign(ctx, t, g); err != nil {
			return err
		}
		// clientScopes keeps offline_access only with the grant refresh_token.
		if sid != "" && slices.Contains(scopes, oidc.ScopeOfflineAccess) {
			refresh, err = p.newRefreshToken(ctx, q, t, g)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return tokenResponse(tk, refresh, g.Scopes), nil
}

// codeCheck does the checks of a code that do not use the time. It examines the
// client, the redirect URI and the PKCE verifier.
func codeCheck(a *store.AuthRequest, c *store.Client, req oidc.AccessTokenRequest) *oidc.Error {
	switch {
	case a.Subject == nil || a.AuthTime == nil || a.ClientID != c.ID:
		return invalidGrant("the code is not valid")
	case a.RedirectURI != req.RedirectURI:
		return invalidGrant("redirect_uri is not the redirect URI of the authorization request")
	case a.CodeChallengeMethod != string(oidc.CodeChallengeMethodS256) || a.CodeChallenge == "" ||
		!validChallenge(req.CodeVerifier) ||
		!oidc.VerifyCodeChallenge(&oidc.CodeChallenge{Challenge: a.CodeChallenge, Method: oidc.CodeChallengeMethodS256}, req.CodeVerifier):
		return invalidGrant("the PKCE verification failed")
	}
	return nil
}

// codeReuse handles a used code that came back. It revokes the session of the
// code with its refresh tokens: the refresh tokens of the code and their
// rotations are in that session. It records the risk decision. Call it in a
// transaction.
func (p *Provider) codeReuse(ctx context.Context, q *store.Q, t *store.Tenant, a *store.AuthRequest, ip string) error {
	in := risk.Input{IP: ip}
	if a.Subject != nil {
		in.IdentityID = *a.Subject
	}
	if a.SessionID == nil {
		return nil
	}
	sess, err := q.GetSessionForUpdate(ctx, t.ID, *a.SessionID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	in.SessionID = sess.ID
	switch {
	case sess.RevokedAt == nil:
		if err := p.d.Sessions.Revoke(ctx, q, t.ID, sess, session.CauseCodeReuse, []string{risk.CauseCodeReuse}); err != nil {
			return err
		}
	case sess.RevokeCause != nil && *sess.RevokeCause == session.CauseCodeReuse:
		// One decision for each reuse incident.
		return nil
	}
	// A session that a sign-out or an administrator revoked gets no revocation,
	// but the decision records the reuse.
	if p.d.Risk == nil {
		return nil
	}
	return p.d.Risk.CodeReuse(ctx, q, t, in)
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
		// The lock order of lockGrant: the read without a lock gives the session of
		// the refresh token. The session of a refresh token does not change.
		rt, err := q.GetRefreshTokenByHashNoLock(ctx, t.ID, id.Hash(req.RefreshToken))
		if errors.Is(err, store.ErrNotFound) {
			return invalidGrant("the refresh token is not valid")
		}
		if err != nil {
			return err
		}
		if rt.ClientID != c.ID {
			return invalidGrant("the refresh token is not valid")
		}
		runTestHook("refresh.read")
		sid := ""
		if rt.SessionID != nil {
			sid = *rt.SessionID
		}
		// lc is the client with the lock: its scopes and its first-party flag apply.
		lc, sess, err := lockGrant(ctx, q, t, c, sid)
		if err != nil {
			return err
		}
		runTestHook("refresh.session_locked")
		rt, err = q.GetRefreshTokenByHash(ctx, t.ID, id.Hash(req.RefreshToken))
		if errors.Is(err, store.ErrNotFound) {
			return invalidGrant("the refresh token is not valid")
		}
		if err != nil {
			return err
		}
		runTestHook("refresh.locked")
		now := p.now().UTC()
		if reusedRefreshToken(rt, sess) {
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
		// An administrator can remove scopes from the client after the issue of the
		// refresh token. The grant keeps only the scopes that the client has at this
		// time, and the new refresh token stores this smaller grant. Thus a refresh
		// cannot add a scope that the grant lost, also when the client gets the scope
		// again. The refresh token is the grant of offline_access. Without this
		// scope, the refresh token is not valid.
		granted := clientScopes(lc, rt.Scopes)
		if !slices.Contains(granted, oidc.ScopeOfflineAccess) {
			return invalidGrant("the client does not have the scope offline_access")
		}
		// A request for fewer scopes gets only the requested scopes that the client
		// has, as an authorization request (RFC 6749 section 3.3). The refresh token
		// can be without a scope that the client lost: a change of the client scopes
		// removes it. Thus a scope that the client does not have is ignored before
		// the check. A scope of the client outside the refresh token gives
		// invalid_scope (RFC 6749 section 6).
		scopes := granted
		if len(req.Scopes) > 0 {
			scopes = nil
			for _, s := range c.KeepScopes(req.Scopes) {
				if !slices.Contains(granted, s) {
					return oidc.ErrInvalidScope().WithDescription("the scope is not a scope of the refresh token")
				}
				scopes = append(scopes, s)
			}
			if len(scopes) == 0 {
				return oidc.ErrInvalidScope().WithDescription("the client does not have the requested scopes")
			}
		}
		ident, err := activeIdentity(ctx, q, t, rt.IdentityID)
		if err != nil {
			return err
		}
		// A revocation of the consent revokes the refresh tokens. This check also
		// refuses a refresh token that a token request issued during the revocation.
		// It examines the scopes of this issue: after a consent for fewer scopes, a
		// refresh for the remaining scopes stays possible.
		if _, err := consentFor(ctx, q, t, lc, rt.IdentityID, scopes, rt.CreatedAt); err != nil {
			return err
		}
		g := grant{
			GrantType: string(oidc.GrantTypeRefreshToken), Client: lc, Identity: ident, SessionID: sess.ID,
			AuthTime: rt.AuthTime, AMR: rt.AMR, ACR: rt.ACR, Scopes: scopes,
		}
		tk, err := p.sign(ctx, t, g)
		if err != nil {
			return err
		}
		// The new refresh token keeps the scopes of the grant, also after a request
		// for fewer scopes (RFC 6749 section 6).
		g.Scopes = granted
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

// reusedRefreshToken tells if a refresh token comes back after its rotation: it is
// used, or the session is revoked because of a reuse.
func reusedRefreshToken(rt *store.RefreshToken, sess *store.Session) bool {
	revokedForReuse := rt.RevokedAt != nil && sess != nil && sess.RevokeCause != nil &&
		*sess.RevokeCause == session.CauseRefreshReuse
	return rt.UsedAt != nil || revokedForReuse
}

// lockGrant locks the rows of a grant before an issue of a refresh token: the
// client row (FOR SHARE) and then the session row (FOR NO KEY UPDATE). The
// refresh token row comes after them. Each revocation of refresh tokens writes the
// client row or the session row before it changes the refresh tokens. Thus an issue
// and a revocation occur one after the other. The revocation sees each refresh
// token of the issue.
//
// It returns the client and the session as they are with the locks. The session is
// nil if sessionID is empty or if the session does not exist. The client must be the
// client of the authentication of the request. These clients get invalid_client:
//   - A client that was deleted and made again.
//   - A client with a different authentication method, secret or JWKS.
func lockGrant(ctx context.Context, q *store.Q, t *store.Tenant, c *store.Client, sessionID string) (*store.Client, *store.Session, error) {
	lc, err := q.GetClientForShare(ctx, t.ID, c.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, invalidClient("the client changed: authenticate the client again")
	}
	if err != nil {
		return nil, nil, err
	}
	if !lc.CreatedAt.Equal(c.CreatedAt) || lc.TokenEndpointAuthMethod != c.TokenEndpointAuthMethod ||
		!sameSecret(lc.SecretHash, c.SecretHash) || !bytes.Equal(lc.JWKS, c.JWKS) {
		return nil, nil, invalidClient("the client changed: authenticate the client again")
	}
	if sessionID == "" {
		return lc, nil, nil
	}
	s, err := q.GetSessionForNoKeyUpdate(ctx, t.ID, sessionID)
	if errors.Is(err, store.ErrNotFound) {
		return lc, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return lc, s, nil
}

// sameSecret tells if two stored secret hashes are the same.
func sameSecret(a, b *string) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

// testHook is for tests only: export_test.go sets it. It runs at the named stage of
// a token issue, for example after the locks of lockGrant. Production code never
// sets it.
var testHook atomic.Pointer[func(stage string)]

func runTestHook(stage string) {
	if f := testHook.Load(); f != nil {
		(*f)(stage)
	}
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
