package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/flow"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// maxLogoutState is the maximum length of the state of a logout flow.
const maxLogoutState = 1024

// logoutHint holds the claims of an id_token_hint of the end session endpoint.
type logoutHint struct {
	Issuer          string        `json:"iss"`
	Subject         string        `json:"sub"`
	Audience        oidc.Audience `json:"aud"`
	AuthorizedParty string        `json:"azp"`
	SessionID       string        `json:"sid"`
}

// endSession is the end session endpoint (OIDC RP-Initiated Logout 1.0). The
// parameters are in the query (GET) or in a form body (POST).
//
// With a valid id_token_hint, it ends the session of the hint without a screen. A
// hint that is not valid gives an error, and the session stays. Without
// id_token_hint, it starts a logout flow and sends the browser to the UI, where the
// person confirms the sign-out. Thus a different site cannot sign the person out
// (logout CSRF).
func (p *Provider) endSession(w http.ResponseWriter, r *http.Request) {
	t := tenantOf(w, r)
	if t == nil {
		return
	}
	params := r.URL.Query()
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
		if err := r.ParseForm(); err != nil {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "the form body is not valid"))
			return
		}
		params = r.PostForm
	}
	if e := singleValues(params); e != nil {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "%s", e.Description))
		return
	}
	if params.Get("id_token_hint") == "" {
		p.confirmLogout(w, r, t, params)
		return
	}
	p.logoutWithHint(w, r, t, params)
}

// logoutWithHint ends the session of a valid id_token_hint. If the session cookie
// is a different session of the same identity, it also ends that session. A session
// cookie of a different identity stays. Then it redirects to the
// post_logout_redirect_uri with the state, but only if the client of the hint
// registered the URI. Else it returns {"signed_out": true}. If the client of the
// hint does not exist (for example, an administrator deleted it), the sessions also
// end, without a redirect.
func (p *Provider) logoutWithHint(w http.ResponseWriter, r *http.Request, t *store.Tenant, params url.Values) {
	ctx := r.Context()
	hint, c, err := p.verifyLogoutHint(ctx, t, params.Get("id_token_hint"), params.Get("client_id"))
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	cookie, err := p.d.Sessions.FromRequest(r, t)
	if err != nil && !errors.Is(err, session.ErrNoSession) {
		httpx.WriteProblem(w, r, err)
		return
	}
	ctx = audit.WithActor(ctx, audit.Actor{Type: audit.ActorIdentity, ID: hint.Subject, IP: httpx.ClientIP(r)})
	err = p.d.Store.Tx(ctx, func(q *store.Q) error {
		if hint.SessionID != "" {
			s, err := q.GetSession(ctx, t.ID, hint.SessionID)
			switch {
			case errors.Is(err, store.ErrNotFound):
			case err != nil:
				return err
			case s.IdentityID == hint.Subject:
				if err := p.d.Sessions.Revoke(ctx, q, t.ID, s, session.CauseSignOut, nil); err != nil {
					return err
				}
			}
		}
		if cookie != nil && cookie.IdentityID == hint.Subject && cookie.ID != hint.SessionID {
			return p.d.Sessions.Revoke(ctx, q, t.ID, cookie, session.CauseSignOut, nil)
		}
		return nil
	})
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if cookie == nil || cookie.IdentityID == hint.Subject {
		session.ClearCookie(w, t)
	}
	if uri := params.Get("post_logout_redirect_uri"); uri != "" && c != nil && slices.Contains(c.PostLogoutRedirectURIs, uri) {
		redirectWith(w, r, uri, url.Values{"state": {params.Get("state")}})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"signed_out": true})
}

// verifyLogoutHint makes sure that raw is an ID token of the tenant. The token must
// have these properties:
//
//   - The type JWT
//   - A signature with a published key of the tenant
//   - The issuer of the tenant and a subject
//   - A client as the audience
//
// It accepts an expired ID token (OIDC RP-Initiated Logout 1.0, section 2). It
// returns the claims and the client of the hint. If clientID is set, it must be an
// audience of the hint. The client is nil if it does not exist.
func (p *Provider) verifyLogoutHint(ctx context.Context, t *store.Tenant, raw, clientID string) (*logoutHint, *store.Client, error) {
	notValid := httpx.E(httpx.ErrInvalidRequest, "id_token_hint is not valid")
	var h logoutHint
	if err := p.d.Keys.Verify(ctx, t.ID, raw, "JWT", &h); err != nil {
		if errors.Is(err, keys.ErrInvalidToken) {
			return nil, nil, notValid
		}
		return nil, nil, err
	}
	// The audience of an access token is the issuer. An ID token has the client as
	// its audience.
	if h.Issuer != t.Issuer || h.Subject == "" || len(h.Audience) == 0 || slices.Contains(h.Audience, t.Issuer) {
		return nil, nil, notValid
	}
	switch {
	case clientID != "":
		if !slices.Contains(h.Audience, clientID) {
			return nil, nil, httpx.E(httpx.ErrInvalidRequest, "client_id is not the audience of id_token_hint")
		}
	case len(h.Audience) == 1:
		clientID = h.Audience[0]
	case h.AuthorizedParty != "" && slices.Contains(h.Audience, h.AuthorizedParty):
		clientID = h.AuthorizedParty
	default:
		return nil, nil, httpx.E(httpx.ErrInvalidRequest, "id_token_hint has more than one audience: send client_id")
	}
	c, err := p.d.Store.Q().GetClient(ctx, t.ID, clientID)
	if errors.Is(err, store.ErrNotFound) {
		return &h, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return &h, c, nil
}

// confirmLogout starts a logout flow for a request without id_token_hint. Then it
// sends the browser to the logout path of the UI: {ui_url}/logout?flow={id}. The session stays until the person
// confirms the sign-out. An unknown client_id gives a flow without a client. The
// flow keeps the post_logout_redirect_uri only if the client registered it.
func (p *Provider) confirmLogout(w http.ResponseWriter, r *http.Request, t *store.Tenant, params url.Values) {
	ctx := r.Context()
	// The flow keeps the state. POST /v1/flows has the same limit.
	if len(params.Get("state")) > maxLogoutState {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "state is too long"))
		return
	}
	var c *store.Client
	if clientID := params.Get("client_id"); clientID != "" {
		got, err := p.d.Store.Q().GetClient(ctx, t.ID, clientID)
		switch {
		case err == nil:
			c = got
		case !errors.Is(err, store.ErrNotFound):
			httpx.WriteProblem(w, r, err)
			return
		}
	}
	if p.d.Flows == nil {
		httpx.WriteProblem(w, r, errors.New("oidc: no flow starter"))
		return
	}
	flowID, err := p.d.Flows.StartLogoutFlow(w, r, t, c, flow.LogoutRequest{
		PostLogoutRedirectURI: params.Get("post_logout_redirect_uri"),
		State:                 params.Get("state"),
		UILocales:             params.Get("ui_locales"),
	})
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, strings.TrimRight(t.UIURL, "/")+"/logout?flow="+url.QueryEscape(flowID), http.StatusFound)
}
