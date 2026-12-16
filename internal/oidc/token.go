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
	var ar, replayed *store.AuthRequest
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
			// the revocation, and only in the time of the used code. This
			// transaction holds the row of the code and only records that the code
			// came back. The revocation locks the session row and the refresh token
			// rows, thus it runs after this transaction (codeReuse). The cause:
			//   - A change of the client locks the rows of its codes after its client lock.
			//   - A refresh locks the session row before the client lock.
			runTestHook("code.replay_locked")
			refusal = invalidGrant("the code is not valid")
			if now.Before(a.ExpiresAt) && codeCheck(a, c, req) == nil {
				replayed = a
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
			// Thus a client cannot try a second code verifier or redirect URI with the
			// same code. A refused exchange needs the code, thus the deletion stops only
			// a person who has the code but not the verifier.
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
	if replayed != nil {
		// The response to the used code does not stop if the client closes the
		// connection.
		runTestHook("code.replayed")
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterRequestTimeout)
		err := p.d.Store.Tx(rctx, func(q *store.Q) error {
			return p.codeReuse(rctx, q, t, replayed, httpx.ClientIP(r))
		})
		cancel()
		if err != nil {
			slog.ErrorContext(rctx, "token: the response to a used code", "err", err, "client_id", c.ID,
				"trace_id", httpx.TraceID(rctx))
			return nil, err
		}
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
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterRequestTimeout)
		defer cancel()
		if derr := p.d.Store.Q().DeleteAuthRequest(dctx, t.ID, ar.ID); derr != nil && !errors.Is(derr, store.ErrNotFound) {
			slog.WarnContext(dctx, "token: delete the auth request", "err", derr, "trace_id", httpx.TraceID(dctx))
		}
	}()
	sid := ""
	if ar.SessionID != nil {
		sid = *ar.SessionID
	}
	for range issueAttempts {
		resp, err = p.codeIssue(ctx, t, c, ar, sid)
		if !errors.Is(err, errGrantChanged) {
			return resp, err
		}
	}
	return nil, errChangedTooOften(ctx, string(oidc.GrantTypeCode), c)
}

// codeIssue issues the tokens of an exchanged code. The checks and the signature run
// first, without locks: thus the before_token hook does not hold a lock. Then a short
// transaction takes the locks of lockGrant, examines the session, the consent and
// the client again, and stores the refresh token. A revocation of the client or of
// the session then sees the new refresh token. If the client changed after the
// signature, it returns errGrantChanged, and the caller discards the tokens.
func (p *Provider) codeIssue(ctx context.Context, t *store.Tenant, c *store.Client, ar *store.AuthRequest, sid string) (*oidc.AccessTokenResponse, error) {
	q := p.d.Store.Q()
	pc, err := grantClient(ctx, q, t, c, string(oidc.GrantTypeCode))
	if err != nil {
		return nil, err
	}
	// A change of the client scopes removes scopes from the stored code (applyScopeChange
	// of the Admin API), also during the exchange. Thus each try reads the scopes of the
	// code again.
	cur, err := q.GetAuthRequest(ctx, t.ID, ar.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, invalidGrant("the code is not valid")
	}
	if err != nil {
		return nil, err
	}
	codeScopes := cur.Scopes
	if sid != "" {
		if _, err := p.d.Sessions.Active(ctx, t, sid); errors.Is(err, session.ErrNoSession) {
			return nil, invalidGrant("the session is not active")
		} else if err != nil {
			return nil, err
		}
	}
	// An administrator can remove the redirect URI after the issue of the code.
	// A native code without a redirect URI does not use this check.
	if ar.RedirectURI != "" && !slices.Contains(pc.RedirectURIs, ar.RedirectURI) {
		return nil, invalidGrant("the redirect URI of the code is not a redirect URI of the client")
	}
	ident, err := activeIdentity(ctx, q, t, *ar.Subject)
	if err != nil {
		return nil, err
	}
	// An administrator can remove scopes from the client after the issue of the
	// code. The tokens get only the scopes that the client has at this time. A new
	// authorization request gets the same scopes.
	scopes := clientScopes(pc, codeScopes)
	if len(scopes) == 0 {
		return nil, invalidGrant("the client does not have the scopes of the code")
	}
	// The person can revoke the consent after the issue of the code.
	if _, err := consentFor(ctx, q, t, pc, ident.ID, scopes, ar.CreatedAt); err != nil {
		return nil, err
	}
	g := grant{
		GrantType: string(oidc.GrantTypeCode), Client: pc, Identity: ident, SessionID: sid, AuthTime: *ar.AuthTime,
		AMR: ar.AMR, ACR: ar.ACR, Scopes: scopes, Nonce: ar.Nonce,
	}
	tk, err := p.sign(ctx, t, g)
	if err != nil {
		return nil, err
	}
	runTestHook("code.signed")
	refresh := ""
	err = p.d.Store.Tx(ctx, func(q *store.Q) error {
		runTestHook("code.before_lock")
		s, err := lockGrant(ctx, q, t, c, pc, string(oidc.GrantTypeCode), sid)
		if err != nil {
			return err
		}
		runTestHook("code.locked")
		if sid != "" && (s == nil || !s.Active(p.now())) {
			return invalidGrant("the session is not active")
		}
		if _, err := consentFor(ctx, q, t, pc, ident.ID, scopes, ar.CreatedAt); err != nil {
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
	return tokenResponse(tk, refresh, scopes), nil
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
// rotations are in that session. It records the risk decision. Call it in its own
// transaction, after the transaction that holds the row of the code.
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
	if sess.RevokedAt != nil {
		// A session that is revoked, for each cause, gets no revocation and no
		// decision, as in refreshReuse. One reuse incident gives one decision.
		return nil
	}
	if err := p.d.Sessions.Revoke(ctx, q, t.ID, sess, session.CauseCodeReuse, []string{risk.CauseCodeReuse}); err != nil {
		return err
	}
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
	for range issueAttempts {
		resp, err := p.refreshOnce(ctx, t, c, req, ip)
		if !errors.Is(err, errGrantChanged) {
			return resp, err
		}
	}
	return nil, errChangedTooOften(ctx, string(oidc.GrantTypeRefreshToken), c)
}

// refreshPrep is the result of the first part of a refresh: the client, the scopes
// and the signed tokens.
type refreshPrep struct {
	client  *store.Client
	granted []string
	scopes  []string
	g       grant
	tk      tokens
}

// refreshOnce does one try of a refresh. The checks and the signature run first,
// without locks (prepareRefresh): thus the before_token hook does not hold a lock.
// Then a short transaction takes the locks of lockGrant and the lock of the refresh
// token. It examines the token and the session again, and stores the rotation. If
// the client changed after the signature, it returns errGrantChanged, and the caller
// discards the tokens.
func (p *Provider) refreshOnce(ctx context.Context, t *store.Tenant, c *store.Client, req oidc.RefreshTokenRequest, ip string) (*oidc.AccessTokenResponse, error) {
	// The read without a lock gives the session of the refresh token. The session of
	// a refresh token does not change.
	rt, err := p.d.Store.Q().GetRefreshTokenByHashNoLock(ctx, t.ID, id.Hash(req.RefreshToken))
	if errors.Is(err, store.ErrNotFound) {
		return nil, invalidGrant("the refresh token is not valid")
	}
	if err != nil {
		return nil, err
	}
	if rt.ClientID != c.ID {
		return nil, invalidGrant("the refresh token is not valid")
	}
	runTestHook("refresh.read")
	// A used or revoked refresh token gets no signature. The locked part gives the
	// response, for example the response to a reuse.
	var prep *refreshPrep
	if rt.UsedAt == nil && rt.RevokedAt == nil {
		if prep, err = p.prepareRefresh(ctx, t, c, rt, req); err != nil {
			return nil, err
		}
	}
	runTestHook("refresh.signed")
	sid := ""
	if rt.SessionID != nil {
		sid = *rt.SessionID
	}
	var resp *oidc.AccessTokenResponse
	var reused bool
	err = p.d.Store.Tx(ctx, func(q *store.Q) error {
		var prepared *store.Client
		if prep != nil {
			prepared = prep.client
		}
		runTestHook("refresh.before_lock")
		sess, err := lockGrant(ctx, q, t, c, prepared, string(oidc.GrantTypeRefreshToken), sid)
		if err != nil {
			return err
		}
		runTestHook("refresh.session_locked")
		rt, err := q.GetRefreshTokenByHash(ctx, t.ID, id.Hash(req.RefreshToken))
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
		// A revocation of the consent takes the exclusive lock of the client and revokes
		// the refresh tokens. Thus this check also refuses the token after a revocation
		// that occurred after the consent check of prepareRefresh.
		if prep == nil || rt.RevokedAt != nil || !now.Before(rt.ExpiresAt) || sess == nil || !sess.Active(now) {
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
		// The new refresh token keeps the scopes of the grant, also after a request
		// for fewer scopes (RFC 6749 section 6).
		g := prep.g
		g.Scopes = prep.granted
		next, err := p.newRefreshToken(ctx, q, t, g)
		if err != nil {
			return err
		}
		resp = tokenResponse(prep.tk, next, prep.scopes)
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

// prepareRefresh does the checks of a refresh without locks and signs the tokens.
func (p *Provider) prepareRefresh(ctx context.Context, t *store.Tenant, c *store.Client, rt *store.RefreshToken, req oidc.RefreshTokenRequest) (*refreshPrep, error) {
	q := p.d.Store.Q()
	pc, err := grantClient(ctx, q, t, c, string(oidc.GrantTypeRefreshToken))
	if err != nil {
		return nil, err
	}
	if !p.now().Before(rt.ExpiresAt) || rt.SessionID == nil {
		return nil, invalidGrant("the refresh token is not valid")
	}
	sess, err := q.GetSession(ctx, t.ID, *rt.SessionID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !sess.Active(p.now())) {
		return nil, invalidGrant("the refresh token is not valid")
	}
	if err != nil {
		return nil, err
	}
	// An administrator can remove scopes from the client after the issue of the
	// refresh token. The grant keeps only the scopes that the client has at this
	// time, and the new refresh token stores this smaller grant. Thus a refresh
	// cannot add a scope that the grant lost, also when the client gets the scope
	// again. The refresh token is the grant of offline_access. Without this scope,
	// the refresh token is not valid.
	granted := clientScopes(pc, rt.Scopes)
	if !slices.Contains(granted, oidc.ScopeOfflineAccess) {
		return nil, invalidGrant("the client does not have the scope offline_access")
	}
	// A request for fewer scopes gets only the requested scopes that the client has,
	// as an authorization request (RFC 6749 section 3.3). The refresh token can be
	// without a scope that the client lost: a change of the client scopes removes it.
	// Thus a scope that the client does not have is ignored before the check. A scope
	// of the client outside the refresh token gives invalid_scope (RFC 6749 section
	// 6).
	scopes := granted
	if len(req.Scopes) > 0 {
		scopes = nil
		for _, s := range pc.KeepScopes(req.Scopes) {
			if !slices.Contains(granted, s) {
				return nil, oidc.ErrInvalidScope().WithDescription("the scope is not a scope of the refresh token")
			}
			scopes = append(scopes, s)
		}
		if len(scopes) == 0 {
			return nil, oidc.ErrInvalidScope().WithDescription("the client does not have the requested scopes")
		}
	}
	ident, err := activeIdentity(ctx, q, t, rt.IdentityID)
	if err != nil {
		return nil, err
	}
	// A revocation of the consent revokes the refresh tokens. This check also refuses
	// a refresh token that a token request issued during the revocation. It examines
	// the scopes of this issue: after a consent for fewer scopes, a refresh for the
	// remaining scopes stays possible.
	if _, err := consentFor(ctx, q, t, pc, rt.IdentityID, scopes, rt.CreatedAt); err != nil {
		return nil, err
	}
	g := grant{
		GrantType: string(oidc.GrantTypeRefreshToken), Client: pc, Identity: ident, SessionID: sess.ID,
		AuthTime: rt.AuthTime, AMR: rt.AMR, ACR: rt.ACR, Scopes: scopes,
	}
	tk, err := p.sign(ctx, t, g)
	if err != nil {
		return nil, err
	}
	return &refreshPrep{client: pc, granted: granted, scopes: scopes, g: g, tk: tk}, nil
}

// reusedRefreshToken tells if a refresh token comes back after its rotation: it is
// used, or the session is revoked because of a reuse.
func reusedRefreshToken(rt *store.RefreshToken, sess *store.Session) bool {
	revokedForReuse := rt.RevokedAt != nil && sess != nil && sess.RevokeCause != nil &&
		*sess.RevokeCause == session.CauseRefreshReuse
	return rt.UsedAt != nil || revokedForReuse
}

// afterRequestTimeout is the maximum time of a database write that continues after
// the client closed the connection.
const afterRequestTimeout = 10 * time.Second

// issueAttempts is the maximum number of tries of an issue of tokens. A try starts
// again if the client changed between the signature and the locks.
const issueAttempts = 3

// errGrantChanged tells that the client changed between the signature of the tokens
// and the locks of lockGrant. The caller discards the tokens and tries again.
var errGrantChanged = errors.New("oidc: the client changed during the issue")

// errChangedTooOften is the error of an issue after issueAttempts tries. A code is
// used, thus an exchange gets invalid_grant. A refresh token and the
// client_credentials grant stay usable, thus their requests can come again. The
// warning has no token data.
func errChangedTooOften(ctx context.Context, gt string, c *store.Client) error {
	slog.WarnContext(ctx, "token: the client changed during each try of the issue", "grant_type", gt,
		"client_id", c.ID, "tries", issueAttempts, "trace_id", httpx.TraceID(ctx))
	if gt == string(oidc.GrantTypeCode) {
		return invalidGrant("the client changed during the exchange: send a new authorization request")
	}
	return oidc.ErrServerError().WithDescription("the client changed during the request: send the request again")
}

// grantClient reads the client of a grant. The client must be the client of the
// authentication of the request, with the grant type gt. These clients get an error:
//   - A client that was deleted and made again: invalid_client.
//   - A client with a different authentication method, secret or JWKS:
//     invalid_client.
//   - A client without the grant type: unauthorized_client.
func grantClient(ctx context.Context, q *store.Q, t *store.Tenant, c *store.Client, gt string) (*store.Client, error) {
	gc, err := q.GetClient(ctx, t.ID, c.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, invalidClient("the client changed: authenticate the client again")
	}
	if err != nil {
		return nil, err
	}
	if !gc.CreatedAt.Equal(c.CreatedAt) || gc.TokenEndpointAuthMethod != c.TokenEndpointAuthMethod ||
		!sameSecret(gc.SecretHash, c.SecretHash) || !bytes.Equal(gc.JWKS, c.JWKS) {
		return nil, invalidClient("the client changed: authenticate the client again")
	}
	if !gc.HasGrant(gt) {
		return nil, oidc.ErrUnauthorizedClient().WithDescription("the client cannot use this grant type")
	}
	return gc, nil
}

// lockGrant takes the locks of an issue of tokens in this order:
//  1. The session row (FOR NO KEY UPDATE).
//  2. The shared advisory lock of the tokens of the client (LockClientTokensShared).
//
// A refresh token row comes after them. The session row comes before the client
// lock, because a flow can hold the session row when it takes the client lock. For
// example, the step_up flow locks the session row and then issues a native code
// (issueCode). With the reverse order, a refresh, a waiting change of the client and
// such a flow can wait for each other. Each revocation of the refresh tokens of a session writes the
// session row first. Each change of a
// client, and each other revocation of its refresh tokens, takes the exclusive
// advisory lock first. Thus an issue and a revocation occur one after the other, and
// the revocation sees each refresh token of the issue. The locks stay only for the
// short writes of the issue: the signature occurs before them.
//
// With the locks, it reads the client again (grantClient). If prepared is not nil,
// the client must be the same version as prepared, the client of the signature:
// else it returns errGrantChanged. It returns the session, or nil if sessionID is
// empty or if the session does not exist.
func lockGrant(ctx context.Context, q *store.Q, t *store.Tenant, c, prepared *store.Client, gt, sessionID string) (*store.Session, error) {
	var s *store.Session
	if sessionID != "" {
		var err error
		s, err = q.GetSessionForNoKeyUpdate(ctx, t.ID, sessionID)
		if errors.Is(err, store.ErrNotFound) {
			s = nil
		} else if err != nil {
			return nil, err
		}
		runTestHook("grant.session_locked")
	}
	if err := q.LockClientTokensShared(ctx, t.ID, c.ID); err != nil {
		return nil, err
	}
	lc, err := grantClient(ctx, q, t, c, gt)
	if err != nil {
		return nil, err
	}
	if prepared != nil && lc.Version != prepared.Version {
		return nil, errGrantChanged
	}
	return s, nil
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

// refreshReuse handles a refresh token that comes back after its rotation. It
// revokes the session with all its refresh tokens and records the risk decision,
// one time for each reuse incident. Call it in a transaction.
func (p *Provider) refreshReuse(ctx context.Context, q *store.Q, t *store.Tenant, rt *store.RefreshToken, sess *store.Session, ip string, now time.Time) error {
	if sess == nil {
		// A refresh token without a session gives no refresh, no revocation and no
		// decision, as in codeReuse.
		return nil
	}
	if sess.RevokedAt != nil {
		// A session that is revoked, for each cause, gets no revocation and no
		// decision. Thus a used refresh token after a sign-out records nothing. One
		// reuse incident gives one decision.
		return nil
	}
	if err := p.d.Sessions.Revoke(ctx, q, t.ID, sess, session.CauseRefreshReuse, []string{risk.CauseRefreshReuse}); err != nil {
		return err
	}
	if p.d.Risk == nil {
		return nil
	}
	return p.d.Risk.RefreshReuse(ctx, q, t, risk.Input{IdentityID: rt.IdentityID, SessionID: sess.ID, IP: ip})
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
	for range issueAttempts {
		resp, err := p.clientCredentialsOnce(ctx, t, c, req)
		if !errors.Is(err, errGrantChanged) {
			return resp, err
		}
	}
	return nil, errChangedTooOften(ctx, string(oidc.GrantTypeClientCredentials), c)
}

// clientCredentialsOnce does one try of a client_credentials grant. It signs the
// token without locks, and then examines the client again with the locks of
// lockGrant. A client that was deleted or changed after the authentication gets no
// token.
func (p *Provider) clientCredentialsOnce(ctx context.Context, t *store.Tenant, c *store.Client, req oidc.ClientCredentialsRequest) (*oidc.AccessTokenResponse, error) {
	gt := string(oidc.GrantTypeClientCredentials)
	pc, err := grantClient(ctx, p.d.Store.Q(), t, c, gt)
	if err != nil {
		return nil, err
	}
	var allowed []string
	for _, s := range pc.Scopes {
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
	g := grant{GrantType: gt, Client: pc, Scopes: scopes}
	tk, err := p.sign(ctx, t, g)
	if err != nil {
		return nil, err
	}
	runTestHook("client_credentials.signed")
	if err := p.d.Store.Tx(ctx, func(q *store.Q) error {
		_, err := lockGrant(ctx, q, t, c, pc, gt, "")
		return err
	}); err != nil {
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
