package flow

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"

	"github.com/oathid/oathid/internal/store"
)

// The OAuth errors of a cancelled flow of the authorize endpoint.
const (
	// oauthAccessDenied: the person cancelled the authentication (RFC 6749, section
	// 4.1.2.1).
	oauthAccessDenied = "access_denied"
	// oauthUnmetAuthentication: no method of the person can give the requested
	// authentication (OpenID Connect Core 1.0, section 3.1.2.6).
	oauthUnmetAuthentication = "unmet_authentication_requirements"
)

// cancelChoice processes the cancel action of a choice step (second_factor or
// step_up) and of the code step of a step_up flow. The flow gets the state failed.
// A flow of the authorize endpoint then has the result "redirect" to the redirect
// URI of the client, with an OAuth error. The error is
// unmet_authentication_requirements if the request had acr values and the step
// offered no method, else access_denied. A browser step_up flow of an app goes back to its return_to value
// (the button "Back to the app").
func (o *op) cancelChoice() error {
	o.status = http.StatusOK
	o.dirty = true
	failure, oauthError, desc := "flow_cancelled", oauthAccessDenied, "the person cancelled the authentication"
	if len(o.d.Offer) == 0 && len(o.d.Auth.ACRValues) > 0 {
		failure, oauthError, desc = "acr_unavailable", oauthUnmetAuthentication,
			"the person cannot get the requested authentication level"
	}
	if err := failFlow(o.ctx, o.q, o.t, o.f, o.d, failure); err != nil {
		return err
	}
	if o.f.ReturnTo == nil {
		return nil
	}
	to := *o.f.ReturnTo
	switch {
	case o.d.Authorize:
		var err error
		if to, err = o.authorizeErrorURL(to, oauthError, desc); err != nil || to == "" {
			return err
		}
	case o.f.Type != typeStepUp || o.f.Mode != modeBrowser:
		// A native step_up flow keeps return_to for its redirect nodes only.
		return nil
	}
	b, err := json.Marshal(map[string]any{"type": "redirect", "redirect_to": to})
	if err != nil {
		return err
	}
	o.f.Result = b
	return nil
}

// authorizeErrorURL returns the error response of the authorization request
// authorizeURL (RFC 6749, section 4.1.2.1): its redirect URI with error,
// error_description, its state and iss (RFC 9207). The authorize endpoint made
// authorizeURL after it examined the redirect URI. If the client does not have the
// redirect URI at this time, the result is "".
func (o *op) authorizeErrorURL(authorizeURL, code, desc string) (string, error) {
	u, err := url.Parse(authorizeURL)
	if err != nil {
		return "", err
	}
	req := u.Query()
	c, err := o.q.GetClient(o.ctx, o.t.ID, o.f.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	redirect := req.Get("redirect_uri")
	if !slices.Contains(c.RedirectURIs, redirect) {
		slog.WarnContext(o.ctx, "the client does not have the redirect URI of the flow", "tenant", o.t.ID, "flow", o.f.ID)
		return "", nil
	}
	return oauthErrorURL(o.t, redirect, req.Get("state"), code, desc)
}

// oauthErrorURL returns the error response of an authorization request (RFC 6749,
// section 4.1.2.1): redirectURI with error, error_description, the state if it is
// not empty, and iss (RFC 9207). The caller makes sure that redirectURI is a
// redirect URI of the client.
func oauthErrorURL(t *store.Tenant, redirectURI, state, code, desc string) (string, error) {
	to, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	params := to.Query()
	params.Set("error", code)
	params.Set("error_description", desc)
	if state != "" {
		params.Set("state", state)
	}
	params.Set("iss", t.Issuer)
	to.RawQuery = params.Encode()
	return to.String(), nil
}
