package oidc

import (
	"errors"
	"net/http"
	"net/url"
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
	scopes := strings.Fields(cl.Scope)
	if !slices.Contains(scopes, oidc.ScopeOpenID) {
		bearerError(w, http.StatusForbidden, "insufficient_scope")
		return
	}
	if ok, err := p.consented(ctx, t, cl, scopes); err != nil {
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

// revoke is the revocation endpoint (RFC 7009). It revokes a refresh token of the
// client. For an access token or an unknown token, it does nothing and also
// returns 200.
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
		rt, err := q.GetRefreshTokenByHash(ctx, t.ID, id.Hash(token))
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if rt.ClientID != c.ID {
			return nil
		}
		return q.RevokeRefreshToken(ctx, t.ID, rt.ID, p.now().UTC())
	})
	if err != nil {
		writeOAuthError(w, r, err)
		return
	}
	writeNoStore(w, http.StatusOK, nil)
}

// endSession is the RP-Initiated Logout endpoint. It revokes the session of the
// cookie and clears the cookie. Then it redirects to the post-logout redirect URI,
// or returns {"signed_out": true}.
func (p *Provider) endSession(w http.ResponseWriter, r *http.Request) {
	t := tenantOf(w, r)
	if t == nil {
		return
	}
	ctx := r.Context()
	// OIDC RP-Initiated Logout: the parameters are in the query (GET) or in a form
	// body (POST).
	query := r.URL.Query()
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "the form body is not valid"))
			return
		}
		query = r.PostForm
	}
	if e := singleValues(query); e != nil {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "%s", e.Description))
		return
	}
	hintToken := query.Get("id_token_hint")
	clientID := query.Get("client_id")
	postLogout := query.Get("post_logout_redirect_uri")
	state := query.Get("state")
	if hintToken != "" {
		// An expired hint is accepted: the provider does not check exp.
		var hint idTokenHint
		if err := p.d.Keys.Verify(ctx, t.ID, hintToken, "JWT", &hint); err != nil || hint.Issuer != t.Issuer {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "id_token_hint is not valid"))
			return
		}
		if clientID != "" && !slices.Contains(hint.Audience, clientID) {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "client_id is not the audience of id_token_hint"))
			return
		}
		if clientID == "" && len(hint.Audience) == 1 {
			clientID = hint.Audience[0]
		}
	}
	var c *store.Client
	if clientID != "" {
		var err error
		c, err = p.d.Store.Q().GetClient(ctx, t.ID, clientID)
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidClient, "the client is not known"))
			return
		}
		if err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
	}
	if postLogout != "" {
		if c == nil {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest,
				"post_logout_redirect_uri needs client_id or id_token_hint"))
			return
		}
		if !slices.Contains(c.PostLogoutRedirectURIs, postLogout) {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest,
				"post_logout_redirect_uri is not a post-logout redirect URI of the client"))
			return
		}
	}
	sess, err := p.d.Sessions.FromRequest(r, t)
	if err != nil && !errors.Is(err, session.ErrNoSession) {
		httpx.WriteProblem(w, r, err)
		return
	}
	if sess != nil {
		if err := p.d.Store.Tx(ctx, func(q *store.Q) error {
			return p.d.Sessions.Revoke(ctx, q, t.ID, sess, session.CauseSignOut, nil)
		}); err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
	}
	session.ClearCookie(w, t)
	if postLogout != "" {
		redirectWith(w, r, postLogout, url.Values{"state": {state}})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"signed_out": true})
}
