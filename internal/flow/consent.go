package flow

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// ConsentRequest holds the values of an authorization request of a client without
// the first-party flag. The consent step uses them.
type ConsentRequest struct {
	// ClientName is the name of the client at the start of the flow.
	ClientName string `json:"client_name,omitempty"`
	// PolicyVersion is the consent policy version of the client at the start of
	// the flow: the version that the person sees. The consent records it.
	PolicyVersion string `json:"policy_version,omitempty"`
	// Scopes are the requested scopes that the client has, in the sequence of the
	// request.
	Scopes []string `json:"scopes"`
	// RedirectURI and State are the values of the request. After a denial, the
	// client gets the error at the redirect URI.
	RedirectURI string `json:"redirect_uri"`
	State       string `json:"state,omitempty"`
	// Force tells that the request has prompt=consent: the flow shows the consent
	// step also if a consent covers the scopes.
	Force bool `json:"force,omitempty"`
	// Granted and Denied tell the decision of the person.
	Granted bool `json:"granted,omitempty"`
	Denied  bool `json:"denied,omitempty"`
	// shown are the scopes that the consent step shows: the requested scopes that
	// the client has at the time of the render. The view of the step sets them
	// before each render, and viewed tells that it did. The flow does not store
	// them.
	shown  []string
	viewed bool
}

// StartConsentFlow starts a browser sign_in flow at the consent step for the
// authorize endpoint. The person has the session s, but no consent covers the
// request. It sets the flow cookie on w. After accept, the result is a redirect to
// returnTo. It returns the flow ID.
func (e *Engine) StartConsentFlow(w http.ResponseWriter, r *http.Request, t *store.Tenant, c *store.Client, s *store.Session, returnTo string, consent ConsentRequest) (string, error) {
	def, err := e.d.Store.Q().GetFlowDefinition(r.Context(), t.ID, typeSignIn)
	if err != nil {
		return "", err
	}
	if !def.Definition.Enabled {
		return "", httpx.E(httpx.ErrFlowDisabled, "")
	}
	rt := returnTo
	d := &flowData{
		Def: def.Definition, Authorize: true, Locale: localeOf(r, t, i18n.Hints{UILocales: uiLocalesOf(returnTo)}),
		Consent: &consent, SessionID: s.ID, IdentityID: s.IdentityID, start: stepConsent,
	}
	f, _, err := e.create(w, r, t, c, typeSignIn, modeBrowser, &rt, d)
	if err != nil {
		return "", err
	}
	return f.ID, nil
}

// askConsent goes to the consent step if these two conditions are true:
//   - The flow is a flow of the authorize endpoint for a client without the
//     first-party flag.
//   - No consent of the identity covers the request.
//
// It returns true if the flow goes to the consent step.
func (o *op) askConsent() (bool, error) {
	cr := o.d.Consent
	if cr == nil || !o.d.Authorize || cr.Granted || cr.Denied || o.d.IdentityID == "" {
		return false, nil
	}
	c, err := o.q.GetClient(o.ctx, o.t.ID, o.f.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		// The authorize endpoint refuses the deleted client.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if c.FirstParty {
		return false, nil
	}
	// An administrator can remove scopes from the client after the start of the flow.
	// The consent step shows and examines only the requested scopes that the client
	// has. Without such a scope, the flow has no consent step, and the authorization
	// request then gives invalid_scope to the client.
	scopes := c.KeepScopes(cr.Scopes)
	if len(scopes) == 0 {
		return false, nil
	}
	if !cr.Force {
		covered, err := o.q.ConsentCovers(o.ctx, o.t.ID, o.d.IdentityID, c, scopes)
		if err != nil || covered {
			return false, err
		}
	}
	cr.Scopes = scopes
	next := stepConsent
	o.f.Step = &next
	o.dirty = true
	return true, nil
}

// flowSessionPresent tells if the request comes with the active session of the flow
// and its identity.
func (o *op) flowSessionPresent() (bool, error) {
	s, err := o.e.d.Sessions.FromRequest(o.r, o.t)
	if errors.Is(err, session.ErrNoSession) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return o.d.SessionID != "" && s.ID == o.d.SessionID && s.IdentityID == o.d.IdentityID, nil
}

// consentActor is the actor of a consent change: the person of the flow.
func (o *op) consentActor() audit.Actor {
	return audit.Actor{Type: audit.ActorIdentity, ID: o.d.IdentityID, IP: o.ip}
}

// acceptConsent stores the consent of the person for the requested scopes and
// completes the flow. The request must come with the session of the flow: a
// different person can have a new session in the same browser.
func (o *op) acceptConsent() error {
	cr := o.d.Consent
	if ok, err := o.flowSessionPresent(); err != nil || !ok {
		if err != nil {
			return err
		}
		return failFlow(o.ctx, o.q, o.t, o.f, o.d, "session_changed")
	}
	// The shared lock of the tokens of the client, before the read of the client.
	// Thus a change of the client (the exclusive lock) cannot occur between the read
	// and the write of the consent.
	if err := o.q.LockClientTokensShared(o.ctx, o.t.ID, o.f.ClientID); err != nil {
		return err
	}
	c, err := o.q.GetClient(o.ctx, o.t.ID, o.f.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		return failFlow(o.ctx, o.q, o.t, o.f, o.d, "client_not_found")
	}
	if err != nil {
		return err
	}
	version := cr.PolicyVersion
	if version == "" {
		version = c.ConsentPolicyVersion
	}
	// An administrator can remove scopes from the client while the consent step is
	// open. The consent gets only the requested scopes that the client has at the
	// time of the accept. Without such a scope, no consent is stored, and the
	// authorization request then gives invalid_scope to the client.
	if scopes := c.KeepScopes(cr.Scopes); len(scopes) > 0 {
		cs := &store.Consent{
			TenantID: o.t.ID, IdentityID: o.d.IdentityID, ClientID: c.ID, Purpose: store.ConsentPurposeClientAccess,
			PolicyVersion: version, Scopes: scopes,
		}
		if err := o.q.GrantConsent(o.ctx, cs); err != nil {
			return err
		}
		if err := audit.Write(o.ctx, o.q, o.t.ID, audit.Entry{
			Action: "consent.granted", TargetType: "client", TargetID: c.ID, Actor: o.consentActor(),
			Details: map[string]any{
				"identity_id": o.d.IdentityID, "scopes": scopes, "purpose": cs.Purpose,
				"policy_version": cs.PolicyVersion,
			},
		}); err != nil {
			return err
		}
	}
	cr.Granted = true
	o.dirty = true
	return o.complete()
}

// denyConsent completes the flow without a consent. The result sends the browser to
// the client with the OAuth error access_denied. The request must come with the
// session of the flow, and the client must continue to have the redirect URI.
func (o *op) denyConsent() error {
	cr := o.d.Consent
	if ok, err := o.flowSessionPresent(); err != nil || !ok {
		if err != nil {
			return err
		}
		return failFlow(o.ctx, o.q, o.t, o.f, o.d, "session_changed")
	}
	c, err := o.q.GetClient(o.ctx, o.t.ID, o.f.ClientID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if c == nil || !slices.Contains(c.RedirectURIs, cr.RedirectURI) {
		return failFlow(o.ctx, o.q, o.t, o.f, o.d, "redirect_uri_removed")
	}
	if err := audit.Write(o.ctx, o.q, o.t.ID, audit.Entry{
		Action: "consent.denied", TargetType: "client", TargetID: o.f.ClientID, Actor: o.consentActor(),
		Details: map[string]any{"identity_id": nilIfEmpty(o.d.IdentityID), "scopes": nonNilList(c.KeepScopes(cr.Scopes))},
	}); err != nil {
		return err
	}
	cr.Denied = true
	o.dirty = true
	return o.complete()
}

// signInResult returns the result of a completed sign_in flow. After a denied
// consent, it is a redirect to the client with the OAuth error access_denied. Else
// it is the default result.
func signInResult(o *op) (any, error) {
	if cr := o.d.Consent; cr != nil && cr.Denied {
		return map[string]any{"type": "redirect", "redirect_to": deniedRedirect(o.t, cr)}, nil
	}
	return defaultResult(o)
}

// deniedRedirect returns the redirect URI of the request with the OAuth error
// access_denied, the state and the issuer (RFC 9207). The authorize endpoint made
// sure that the redirect URI is a redirect URI of the client.
func deniedRedirect(t *store.Tenant, cr *ConsentRequest) string {
	to, err := oauthErrorURL(t, cr.RedirectURI, cr.State, oauthAccessDenied, "the person denied the consent")
	if err != nil {
		return cr.RedirectURI
	}
	return to
}

// consentNodes returns the nodes of the consent group of the settings step: a text
// node and a revoke button for each active consent.
func consentNodes(consents []*store.Consent) []node {
	var out []node
	for _, cs := range consents {
		if !cs.Active() {
			continue
		}
		name := cs.ClientName
		if name == "" {
			name = cs.ClientID
		}
		text := node{Type: "text", Name: "consent." + cs.ClientID, Group: "consent", Text: &message{
			Key: "info.consent", Text: "{client_name} has access to: {scopes}", Type: "info",
			Context: map[string]any{
				"client_id": cs.ClientID, "client_name": name, "scopes": nonNilList(cs.Scopes),
				"granted_at": cs.GrantedAt.UTC().Format(time.RFC3339),
			},
		}}
		revoke := buttonNode("revoke_consent", cs.ClientID, lblRevoke)
		revoke.Group = "consent"
		out = append(out, text, revoke)
	}
	return out
}

// revokeConsent revokes the consent of the identity for the client of the value
// revoke_consent, with the refresh tokens and the codes of that client for the
// identity. The token endpoint and the userinfo endpoint also refuse the tokens of a
// revoked consent. A recent authentication is not necessary for a revocation (flow
// contract).
func (o *op) revokeConsent(values map[string]json.RawMessage) error {
	clientID, ok := str(values, "revoke_consent")
	if !ok || clientID == "" || len(clientID) > 200 {
		return invalidValue("revoke_consent")
	}
	// The read without a lock refuses a client without an active consent. Thus a
	// request cannot take the exclusive lock of a client that it has no consent for.
	if cs, err := o.q.GetConsent(o.ctx, o.t.ID, o.d.IdentityID, clientID); errors.Is(err, store.ErrNotFound) ||
		(err == nil && !cs.Active()) {
		return invalidValue("revoke_consent")
	} else if err != nil {
		return err
	}
	// The exclusive lock of the tokens of the client. An issue of tokens that
	// started before the revocation ends first. Thus the revocation below sees its
	// refresh token.
	if err := o.q.LockClientTokens(o.ctx, o.t.ID, clientID); err != nil {
		return err
	}
	cs, err := o.q.RevokeConsent(o.ctx, o.t.ID, o.d.IdentityID, clientID, o.now)
	if errors.Is(err, store.ErrNotFound) {
		return invalidValue("revoke_consent")
	}
	if err != nil {
		return err
	}
	if err := o.q.RevokeClientRefreshTokens(o.ctx, o.t.ID, o.d.IdentityID, clientID, o.now); err != nil {
		return err
	}
	if err := o.q.DeleteConsentCodes(o.ctx, o.t.ID, o.d.IdentityID, clientID); err != nil {
		return err
	}
	if err := audit.Write(o.ctx, o.q, o.t.ID, audit.Entry{
		Action: "consent.revoked", TargetType: "client", TargetID: clientID, Actor: o.consentActor(),
		Details: map[string]any{"identity_id": o.d.IdentityID, "scopes": nonNilList(cs.Scopes)},
	}); err != nil {
		return err
	}
	m := msgConsentRevoked
	return o.toSettings(&m)
}

// nonNilList returns v, or an empty list if v is nil.
func nonNilList(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}
