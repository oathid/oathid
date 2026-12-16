package oidc

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// accessClaims holds the claims of an access token that the provider checks.
type accessClaims struct {
	Issuer    string        `json:"iss"`
	Subject   string        `json:"sub"`
	Audience  oidc.Audience `json:"aud"`
	Expiry    int64         `json:"exp"`
	ClientID  string        `json:"client_id"`
	Scope     string        `json:"scope"`
	SessionID string        `json:"sid"`
	IssuedAt  int64         `json:"iat"`
}

// bearerError writes a 401 (or 403) response with the WWW-Authenticate header of
// RFC 6750. An empty code means that the request has no token.
func bearerError(w http.ResponseWriter, status int, code string) {
	h := `Bearer`
	if code != "" {
		h += ` error="` + code + `"`
	}
	w.Header().Set("WWW-Authenticate", h)
	var body any
	if code != "" {
		body = oauthError{Error: code}
	}
	writeNoStore(w, status, body)
}

// userinfo is the UserInfo endpoint. It accepts an access token of this tenant in
// the Authorization header.
func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	t := tenantOf(w, r)
	if t == nil {
		return
	}
	ctx := r.Context()
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	}
	scheme, tok, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	tok = strings.TrimSpace(tok)
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" {
		bearerError(w, http.StatusUnauthorized, "")
		return
	}
	var cl accessClaims
	if err := p.d.Keys.Verify(ctx, t.ID, tok, "at+jwt", &cl); err != nil {
		bearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	if cl.Issuer != t.Issuer || !slices.Contains(cl.Audience, t.Issuer) || p.now().Unix() >= cl.Expiry ||
		cl.SessionID == "" || cl.Subject == "" {
		bearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	sess, err := p.d.Sessions.Active(ctx, t, cl.SessionID)
	if errors.Is(err, session.ErrNoSession) {
		bearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	if err != nil {
		writeOAuthError(w, r, err)
		return
	}
	if sess.IdentityID != cl.Subject {
		bearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	// A token of a deleted client is refused.
	c, err := p.d.Store.Q().GetClient(ctx, t.ID, cl.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		bearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	if err != nil {
		writeOAuthError(w, r, err)
		return
	}
	// An administrator can remove scopes from the client after the issue of the
	// token. The token gives only the claims of the scopes that the client has at
	// this time.
	scopes := clientScopes(c, strings.Fields(cl.Scope))
	if !slices.Contains(scopes, oidc.ScopeOpenID) {
		bearerError(w, http.StatusForbidden, "insufficient_scope")
		return
	}
	if ok, err := p.consented(ctx, t, c, cl, scopes); err != nil {
		writeOAuthError(w, r, err)
		return
	} else if !ok {
		bearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	ident, err := p.d.Store.Q().GetIdentity(ctx, t.ID, cl.Subject)
	if errors.Is(err, store.ErrNotFound) {
		bearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	if err != nil {
		writeOAuthError(w, r, err)
		return
	}
	if ident.State != "active" {
		bearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	out := userClaims(ident, scopes)
	out["sub"] = ident.ID
	writeNoStore(w, http.StatusOK, out)
}

// revoke is the revocation endpoint (RFC 7009). For a refresh token of the client,
// it revokes the grant: each refresh token of the session of the token for the
// client. A refresh token that comes back after its rotation gets the response of
// a refresh with it: OathID revokes the session and records the reuse. For an
// access token, an unknown token or a token of a different client, it does nothing.
// Each of these requests gets 200.
func (p *Provider) revoke(w http.ResponseWriter, r *http.Request) {
	t := tenantOf(w, r)
	if t == nil {
		return
	}
	ctx := r.Context()
	if err := parsePostForm(w, r); err != nil {
		writeOAuthError(w, r, err)
		return
	}
	c, err := p.authenticateClient(ctx, r, t)
	if err != nil {
		writeOAuthError(w, r, err)
		return
	}
	token := r.PostForm.Get("token")
	if token == "" {
		writeOAuthError(w, r, oidc.ErrInvalidRequest().WithDescription("token is missing"))
		return
	}
	err = p.d.Store.Tx(ctx, func(q *store.Q) error {
		// The lock order of lockGrant: the session row, the shared lock of the client
		// and then the refresh token rows. A change of the client (the exclusive lock)
		// changes the refresh tokens of the client in the order of their rows. Without
		// the client lock, the change can wait for a token row of this revocation. At
		// the same time, this revocation can wait for an older token row of the change.
		rt, err := q.GetRefreshTokenByHashNoLock(ctx, t.ID, id.Hash(token))
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if rt.ClientID != c.ID {
			return nil
		}
		var sess *store.Session
		if rt.SessionID != nil {
			sess, err = q.GetSessionForNoKeyUpdate(ctx, t.ID, *rt.SessionID)
			if errors.Is(err, store.ErrNotFound) {
				sess = nil
			} else if err != nil {
				return err
			}
		}
		if err := q.LockClientTokensShared(ctx, t.ID, c.ID); err != nil {
			return err
		}
		rt, err = q.GetRefreshTokenByHash(ctx, t.ID, id.Hash(token))
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		runTestHook("revoke.locked")
		now := p.now().UTC()
		if reusedRefreshToken(rt, sess) {
			return p.refreshReuse(ctx, q, t, rt, sess, httpx.ClientIP(r), now)
		}
		// A revoked refresh token that was not used revokes nothing more: the session
		// can have a newer grant of the client.
		if rt.RevokedAt != nil {
			return nil
		}
		if rt.SessionID != nil {
			return q.RevokeSessionClientRefreshTokens(ctx, t.ID, *rt.SessionID, c.ID, now)
		}
		return q.RevokeRefreshToken(ctx, t.ID, rt.ID, now)
	})
	if err != nil {
		writeOAuthError(w, r, err)
		return
	}
	writeNoStore(w, http.StatusOK, nil)
}
