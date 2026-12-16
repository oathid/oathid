package flow

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"

	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/store"
)

// The logout flow: at the logout step, the person confirms a sign-out. Only the end
// session endpoint starts it, for a request without id_token_hint (OIDC RP-Initiated
// Logout 1.0, section 2). Browser mode only.
func init() {
	registerFlowKind(typeLogout, flowKind{firstStep: stepLogout, internal: true, noRisk: true, result: logoutResult})
}

const (
	typeLogout = "logout"
	stepLogout = "logout"
)

// logoutData holds the values of a logout flow.
type logoutData struct {
	// ClientName is the name of the client of the request. It is empty if the
	// request did not name a known client.
	ClientName string `json:"client_name,omitempty"`
	// PostLogoutRedirectURI is a post-logout redirect URI of the client, or empty.
	PostLogoutRedirectURI string `json:"post_logout_redirect_uri,omitempty"`
	State                 string `json:"state,omitempty"`
	// Cancelled tells that the person did not confirm the sign-out.
	Cancelled bool `json:"cancelled,omitempty"`
}

// LogoutRequest holds the values of an end session request without id_token_hint.
type LogoutRequest struct {
	// PostLogoutRedirectURI is the value of post_logout_redirect_uri. The flow keeps
	// it only if the client registered it.
	PostLogoutRedirectURI string
	// State is the state parameter.
	State string
	// UILocales is the ui_locales parameter.
	UILocales string
}

// StartLogoutFlow starts a browser logout flow for the end session endpoint. It sets
// the flow cookie on w and returns the flow ID. c is the client of the request. It is
// nil if the request did not name a known client. The flow keeps the post-logout
// redirect URI only if c registered it.
func (e *Engine) StartLogoutFlow(w http.ResponseWriter, r *http.Request, t *store.Tenant, c *store.Client, req LogoutRequest) (string, error) {
	l := &logoutData{}
	if c != nil {
		l.ClientName = c.Name
		if l.ClientName == "" {
			l.ClientName = c.ID
		}
		if req.PostLogoutRedirectURI != "" && slices.Contains(c.PostLogoutRedirectURIs, req.PostLogoutRedirectURI) {
			l.PostLogoutRedirectURI = req.PostLogoutRedirectURI
			l.State = req.State
		}
	} else {
		// A logout flow without a client has an empty client ID.
		c = &store.Client{}
	}
	d := &flowData{Locale: localeOf(r, t, i18n.Hints{UILocales: req.UILocales}), Logout: l}
	f, _, err := e.create(w, r, t, c, typeLogout, modeBrowser, nil, d)
	if err != nil {
		return "", err
	}
	return f.ID, nil
}

// logoutResult returns the result of a completed logout flow: signed_out with the
// post-logout redirect URI and the state, or a redirect to null after cancel. The
// client must have the post-logout redirect URI at this time. An administrator can
// remove it after the start of the flow: then the result has no redirect URI.
func logoutResult(o *op) (any, error) {
	l := o.d.Logout
	if l == nil {
		l = &logoutData{}
	}
	if l.Cancelled {
		return map[string]any{"type": "redirect", "redirect_to": nil}, nil
	}
	var to *string
	if l.PostLogoutRedirectURI != "" {
		registered, err := o.postLogoutRegistered(l.PostLogoutRedirectURI)
		if err != nil {
			return nil, err
		}
		if registered {
			u := withState(l.PostLogoutRedirectURI, l.State)
			to = &u
		} else {
			slog.InfoContext(o.ctx, "post-logout redirect removed", "tenant", o.t.ID, "flow", o.f.ID,
				"err", "the client does not have the post-logout redirect URI at this time")
		}
	}
	return map[string]any{"type": "signed_out", "redirect_to": to}, nil
}

// postLogoutRegistered tells if the client of the flow has the post-logout redirect
// URI uri at this time.
func (o *op) postLogoutRegistered(uri string) (bool, error) {
	if o.f.ClientID == "" {
		return false, nil
	}
	c, err := o.q.GetClient(o.ctx, o.t.ID, o.f.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return slices.Contains(c.PostLogoutRedirectURIs, uri), nil
}

// withState returns uri with the state parameter added to its query. An empty state
// gives uri without a change.
func withState(uri, state string) string {
	if state == "" {
		return uri
	}
	u, err := url.Parse(uri)
	if err != nil {
		return uri
	}
	q := u.Query()
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return u.String()
}
