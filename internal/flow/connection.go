package flow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/ext/social"
	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/device"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// The sign-in through a connection (issue #35, record 0032, items 9, 10 and 12), in
// browser mode:
//
//   - The identifier step of the sign_in and registration flows has a redirect node
//     for each enabled connection of the tenant with a button. Its URL is the start
//     URL.
//   - The start makes sure that the flow cookie agrees with the flow. It keeps the
//     hash of the state, the nonce and the PKCE verifier in the flow, and sends the
//     browser to the provider (303).
//   - The callback examines the state AND the flow cookie: the flow of the state must
//     be the flow of the cookie. Thus an attacker cannot send the callback URL of an
//     account of the attacker to a different person (login CSRF).
//   - The POST callback (response_mode=form_post) does not have the cookie, because
//     the browser does not send a SameSite=Lax cookie with a cross-site POST. It
//     examines the state only, keeps the values for a maximum of five minutes, and
//     sends the browser to the GET callback with a one-time resume value. The GET
//     then does the cookie check.
//   - After the callback, OathID sends the browser to the UI path of the flow (303).
//
// A connection of the type saml (issue #37, record 0032, item 13) uses the same
// steps. The start keeps the ID of the AuthnRequest in the flow, and RelayState
// holds the state value. The identity provider sends the response with the HTTP-POST
// binding only: the POST callback examines RelayState and InResponseTo, and keeps
// the SAMLResponse until the GET callback. The GET callback examines the response
// (connectors.SAMLSP.Complete). SAML 2.0 is for browser flows only (item 81): a
// native flow and the step step_up do not use it.
//
// Issue #36 adds these parts:
//
//   - Email domains (items 31 and 32, connection_domain.go): an email address with a
//     domain of a connection goes to the step connection, with the redirect node of
//     that connection.
//   - Native mode (item 26, connection_native.go): the start URL has the one-time
//     value start in place of the flow cookie. The callback sends the browser to the
//     return_to of the flow with a one-time code, and the app sends the code and the
//     PKCE verifier of the flow in the step connection_return.
//   - Step-up (item 75): the step step_up offers the redirect nodes of the
//     connections of the identity, for a recent sign-in only.
//
// No log contains the email address, the subject, a code, a token or a secret.

// methodConnection is the method of a sign-in through a connection.
const methodConnection = "connection"

// keepCallback is the maximum time that the flow keeps the values of a POST callback.
const keepCallback = 5 * time.Minute

// upstreamMaxAge is the maximum time from the start to the callback.
const upstreamMaxAge = 15 * time.Minute

// upstreamState is the state of a sign-in through a connection.
type upstreamState struct {
	ConnectionID string `json:"connection_id"`
	// StateHash is the hash of the random part of the state parameter.
	StateHash []byte `json:"state_hash"`
	Nonce     string `json:"nonce"`
	// Verifier is the PKCE code verifier.
	Verifier string `json:"verifier"`
	// RequestID is the ID of the SAML AuthnRequest. A SAML response must have it as
	// its InResponseTo.
	RequestID string    `json:"request_id,omitempty"`
	StartedAt time.Time `json:"started_at"`
	// Used tells that a callback used the state: a POST callback, or the GET
	// callback of a native flow.
	Used bool `json:"used,omitempty"`
	// Kept holds the values of a POST callback until the GET callback.
	Kept *keptCallback `json:"kept,omitempty"`
	// From is the step of the redirect node of the start: identifier, connection or
	// step_up. An empty value is the identifier step.
	From string `json:"from,omitempty"`
	// Name is the name of the connection, for the step connection_return.
	Name string `json:"name,omitempty"`
	// Account is the account at the provider in native mode, from the callback to
	// the step connection_return. ReturnHash is the hash of the one-time code of the
	// return URI, and ReturnExpires the end of that code.
	Account       *keptAccount `json:"account,omitempty"`
	ReturnHash    []byte       `json:"return_hash,omitempty"`
	ReturnExpires *time.Time   `json:"return_expires_at,omitempty"`
}

// from returns the step of the redirect node of the start.
func (u *upstreamState) from() string {
	if u.From == "" {
		return stepIdentifier
	}
	return u.From
}

// keptAccount is the account at the provider that a native flow keeps until the
// step connection_return. The claims are personal data: no log contains them.
type keptAccount struct {
	Subject string         `json:"subject"`
	Claims  map[string]any `json:"claims"`
}

// keptCallback holds the values of a POST callback.
type keptCallback struct {
	Code  string `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
	// SAMLResponse is the SAMLResponse value of a SAML connection.
	SAMLResponse string `json:"saml_response,omitempty"`
	// ResumeHash is the hash of the random part of the resume value.
	ResumeHash []byte    `json:"resume_hash"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// connectionNode is the data of one redirect node.
type connectionNode struct {
	ID, Name, Provider, URL string
}

// pendingConnection is the kind of the pending registration of an upstream sign-in.
// It applies when the account at the provider does not give a necessary trait
// (record 0032, items 28 and 74).
const pendingConnection = "connection"

func init() {
	registerPendingKind(pendingConnection, finishUpstream)
}

// upstreamAccount is the account of an upstream registration that waits for the
// profile step. OathID makes the identity after the step, with these values and the
// traits of the step (finishUpstream).
type upstreamAccount struct {
	ConnectionID string `json:"connection_id"`
	// Name is the name of the connection for the messages.
	Name    string `json:"name"`
	Subject string `json:"subject"`
	// Identifiers are the identifiers of the traits before the step, with their
	// sources. An identifier of the account has the source connection. An
	// identifier that the before_registration hook added has the source hook.
	// Verified tells that the provider proved the identifier (upstreamProved).
	Identifiers []upstreamIdentifier `json:"identifiers,omitempty"`
	// Source is the source of a different identifier: an identifier from the
	// profile step.
	Source string `json:"source"`
	// AMR are the AMR values of the provider for the factor (upstreamAMR).
	AMR []string `json:"amr"`
}

// upstreamIdentifier is an identifier of an upstream registration.
type upstreamIdentifier struct {
	Type     string `json:"type"`
	Value    string `json:"value"`
	Source   string `json:"source"`
	Verified bool   `json:"verified,omitempty"`
}

// params returns the verified identifiers and the sources of the identity.
func (a *upstreamAccount) params() (verified []identity.IdentifierRef, sources map[identity.IdentifierRef]string) {
	sources = map[identity.IdentifierRef]string{}
	for _, idf := range a.Identifiers {
		ref := identity.IdentifierRef{Type: idf.Type, Value: idf.Value}
		sources[ref] = idf.Source
		if idf.Verified {
			verified = append(verified, ref)
		}
	}
	return verified, sources
}

func msgConnectionFailed(name string) message {
	return message{Key: "error.connection_failed",
		Text: "The sign-in with " + name + " did not complete. Try again or use a different method.", Type: "error",
		Context: map[string]any{"name": name}}
}

func msgConnectionTraitsMissing(name string) message {
	return message{Key: "error.connection_traits_missing",
		Text: name + " did not give the data that your account must have.", Type: "error",
		Context: map[string]any{"name": name}}
}

// viewIdentifier reads the enabled connections of the tenant with a button, for the
// redirect nodes. Only the sign_in and registration flows have them, in browser mode
// and in native mode with return_to (record 0032, items 26, 31 and 54).
func viewIdentifier(v *viewCtx) error {
	v.d.connections = v.d.connections[:0]
	if !redirectsAllowed(v.f, v.d) || !signInOrRegistration(v.f.Type) {
		return nil
	}
	cs, err := v.e.d.Store.Q().ListEnabledConnections(v.ctx, v.t.ID)
	if err != nil {
		return err
	}
	for _, c := range cs {
		if !usable(v.f, c) || !c.Config.HasButton() {
			continue
		}
		v.d.connections = append(v.d.connections, nodeOf(v.t, v.f, v.d, c))
	}
	return nil
}

// usable tells if the flow can use the connection: an enabled connection of a
// supported type. SAML 2.0 is for browser flows only (record 0032, item 81).
func usable(f *store.Flow, c *store.Connection) bool {
	if !c.Enabled || !connectors.Upstream(c.Type) {
		return false
	}
	return c.Type != connectors.TypeSAML || f.Mode == modeBrowser
}

// redirectsAllowed tells if the flow can have redirect nodes: a browser flow, or a
// native flow with return_to and the PKCE challenge of its start whose start value is
// not used (record 0032, items 26, 54 and 55).
func redirectsAllowed(f *store.Flow, d *flowData) bool {
	switch f.Mode {
	case modeBrowser:
		return true
	case modeNative:
		return f.ReturnTo != nil && d.Native != nil && d.NativeStart != ""
	}
	return false
}

// startURL returns the start URL of the connection in the flow. In native mode, it
// has the start value of the flow.
func startURL(t *store.Tenant, f *store.Flow, d *flowData, connectionID string) string {
	u := strings.TrimRight(t.Issuer, "/") + "/v1/flows/" + f.ID + "/connections/" + connectionID
	if f.Mode == modeNative {
		u += "?start=" + url.QueryEscape(d.NativeStart)
	}
	return u
}

// nodeOf returns the data of the redirect node of the connection.
func nodeOf(t *store.Tenant, f *store.Flow, d *flowData, c *store.Connection) connectionNode {
	provider := c.Type
	if p := c.PresetName(); p != "" {
		provider = p
	}
	return connectionNode{ID: c.ID, Name: c.Name, Provider: provider, URL: startURL(t, f, d, c.ID)}
}

// redirectNodes returns a redirect node for each connection of the view, in the
// group of the node.
func redirectNodes(d *flowData, group string) []node {
	out := make([]node, 0, len(d.connections))
	for _, c := range d.connections {
		l := label{Key: "button.connection", Text: "Continue with " + c.Name, Context: map[string]any{"name": c.Name}}
		out = append(out, node{Type: "redirect", Name: "connection", Group: group, Value: c.ID, URL: c.URL, Provider: c.Provider, Label: &l})
	}
	return out
}

// callbackURL returns the redirect URI of a connection.
func callbackURL(t *store.Tenant, connectionID string) string {
	return strings.TrimRight(t.Issuer, "/") + "/v1/connections/" + connectionID + "/callback"
}

// uiURL returns the UI path of the flow after a callback in browser mode.
func uiURL(t *store.Tenant, f *store.Flow) string {
	path := "/sign-in"
	switch f.Type {
	case typeRegistration:
		path = "/registration"
	case typeSettings:
		path = "/account"
	case typeStepUp:
		path = "/step-up"
	}
	return strings.TrimRight(t.UIURL, "/") + path + "?flow=" + url.QueryEscape(f.ID)
}

// upstreamHome returns the step of the redirect nodes to which the flow returns
// after an upstream sign-in that did not complete: step_up in a flow whose choice
// step is step_up (record 0032, item 75), else identifier.
func upstreamHome(f *store.Flow) string {
	if flowKinds[f.Type].choiceStep == stepStepUp {
		return stepStepUp
	}
	return stepIdentifier
}

// toHome returns the flow to the step of its redirect nodes (upstreamHome), without
// the upstream state and the routed connection. A native flow gets a new start
// value (record 0032, item 55).
func (o *op) toHome() error {
	o.d.Upstream, o.d.Routed, o.dirty = nil, nil, true
	if o.f.Mode == modeNative && o.f.ReturnTo != nil {
		o.d.NativeStart = id.Secret(32)
	}
	if upstreamHome(o.f) == stepStepUp {
		return o.toChoice()
	}
	next := stepIdentifier
	o.f.Step = &next
	if o.f.Type == typeSignIn && o.d.has(methodPasskey) {
		if err := o.e.beginLogin(o.t, o.d); err != nil {
			slog.WarnContext(o.ctx, "passkey options not available", "tenant", o.t.ID, "err", err)
		}
	}
	return nil
}

// noticeStep tells if the current step of the flow shows the messages of an upstream
// sign-in (flowData.Notice). These steps show them:
//
//   - The step of the redirect nodes (upstreamHome)
//   - The step settings of a settings flow, with the redirect nodes link_connection
//     (record 0032, item 30)
func noticeStep(f *store.Flow) bool {
	if f.Step == nil {
		return false
	}
	return *f.Step == upstreamHome(f) || (f.Type == typeSettings && *f.Step == stepSettings)
}

// atUpstream tells if the flow is at a step of an upstream sign-in. These steps are
// a step of redirect nodes (noticeStep), connection and connection_return.
func atUpstream(f *store.Flow) bool {
	if f.State != stateActive || f.Step == nil {
		return false
	}
	return noticeStep(f) || *f.Step == stepConnection || *f.Step == stepConnectionReturn
}

// seeOther sends the browser to u with 303.
func seeOther(w http.ResponseWriter, r *http.Request, u string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u, http.StatusSeeOther)
}

// splitValue reads a state or a resume value: the flow ID, ".", and a random part.
func splitValue(v string) (flowID, secret string, ok bool) {
	if len(v) > 256 {
		return "", "", false
	}
	flowID, secret, found := strings.Cut(v, ".")
	if !found || secret == "" || !flowIDPattern.MatchString(flowID) || len(flowID) > 64 {
		return "", "", false
	}
	return flowID, secret, true
}

// hashEqual compares the hash of the secret with want in constant time.
func hashEqual(secret string, want []byte) bool {
	return len(want) > 0 && subtle.ConstantTimeCompare(id.Hash(secret), want) == 1
}

// socialConnection returns the connection for the module, with the secrets in
// clear text and the HTTP client of the upstream calls.
func (e *Engine) socialConnection(t *store.Tenant, c *store.Connection) (social.Provider, social.Connection, error) {
	p, err := e.d.Connectors.Social(connectors.SocialModule(c.Type))
	if err != nil {
		return nil, social.Connection{}, err
	}
	mk := e.d.Keys.MasterKey()
	open := func(enc []byte, name string) (string, error) {
		if len(enc) == 0 {
			return "", nil
		}
		b, err := mk.Open(enc, connectors.SecretAAD(t.ID, c.ID, name))
		return string(b), err
	}
	secret, err := open(c.ClientSecretEnc, connectors.SecretClient)
	if err != nil {
		return nil, social.Connection{}, err
	}
	key, err := open(c.PrivateKeyEnc, connectors.SecretPrivateKey)
	if err != nil {
		return nil, social.Connection{}, err
	}
	raw, err := json.Marshal(connectors.ConfigFor(c, secret, key))
	if err != nil {
		return nil, social.Connection{}, err
	}
	return p, social.Connection{TenantID: t.ID, ID: c.ID, Config: raw, HTTPClient: e.d.Upstream}, nil
}

// samlProvider returns OathID as the SAML service provider of the connection, with
// its private key in clear text and the metadata of the identity provider.
func (e *Engine) samlProvider(ctx context.Context, t *store.Tenant, c *store.Connection) (*connectors.SAMLSP, error) {
	key, err := e.d.Keys.MasterKey().Open(c.PrivateKeyEnc, connectors.SecretAAD(t.ID, c.ID, connectors.SecretSAMLKey))
	if err != nil {
		return nil, errors.New("the private key of the connection does not decrypt")
	}
	return e.d.Connectors.SAML().ServiceProvider(ctx, e.d.Upstream, t.Issuer, c, key)
}

// handleSAMLMetadata is GET /v1/connections/{connection_id}/saml/metadata: the
// metadata of OathID as the SAML service provider of the connection (record 0032,
// item 13). A disabled connection also has metadata: tenant staff give it to the
// identity provider before they enable the connection.
func (e *Engine) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	t := tenant.FromContext(r.Context())
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	c, err := e.connectionOf(r, t)
	if err == nil && c.Type != connectors.TypeSAML {
		err = httpx.E(httpx.ErrNotFound, "")
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	b, err := connectors.SAMLMetadata(t.Issuer, c)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

// failedAttempt identifies the upstream sign-in that failed: by the state hash after
// its callback, or by the step and the time of its start for a failure at the start.
type failedAttempt struct {
	stateHash []byte
	from      string
	began     time.Time
}

// afterStart returns the attempt of a start at the step from that began at began.
func afterStart(from string, began time.Time) failedAttempt {
	return failedAttempt{from: from, began: began}
}

// afterCallbackOf returns the attempt of the callback with the upstream state up.
func afterCallbackOf(up upstreamState) failedAttempt { return failedAttempt{stateHash: up.StateHash} }

// current tells if the flow still has the failed attempt. A different start at the
// same time can change the flow, for example a second start URL or the action cancel
// and a new start. Then the failure does not change the flow.
func (a failedAttempt) current(f *store.Flow, d *flowData) bool {
	cur := d.Upstream
	if a.stateHash == nil {
		// The failed start set no upstream state. A newer upstream state is of a
		// different start.
		return *f.Step == a.from && (cur == nil || cur.StartedAt.Before(a.began))
	}
	// A browser callback removed the upstream state. A native callback keeps it for
	// the account of the provider (upstreamKeep).
	if cur == nil {
		return f.Mode != modeNative
	}
	return bytes.Equal(cur.StateHash, a.stateHash)
}

// notice returns the flow to the step of its redirect nodes with the step messages,
// and removes its upstream state. A flow at a different step, or a flow that no
// longer has the failed attempt, does not change.
func (e *Engine) notice(ctx context.Context, t *store.Tenant, flowID string, attempt failedAttempt, msgs ...message) error {
	return e.d.Store.Tx(ctx, func(q *store.Q) error {
		f, err := q.GetFlowForUpdate(ctx, t.ID, flowID)
		if err != nil {
			return err
		}
		if !atUpstream(f) {
			return nil
		}
		d, err := decodeData(f)
		if err != nil {
			return err
		}
		if !attempt.current(f, d) {
			return nil
		}
		o := &op{e: e, ctx: ctx, q: q, t: t, f: f, d: d, now: time.Now().UTC()}
		if noticeStep(f) {
			d.Upstream = nil
		} else if err := o.toHome(); err != nil {
			return err
		}
		d.Notice = msgs
		if f.Data, err = json.Marshal(d); err != nil {
			return err
		}
		return q.UpdateFlow(ctx, f)
	})
}

// connectionFailed logs the cause, adds error.connection_failed to the flow and
// sends the browser to the UI, or to the return_to of a native flow. The cause must
// not contain personal data. attempt is the sign-in that failed (notice).
func (e *Engine) connectionFailed(w http.ResponseWriter, r *http.Request, t *store.Tenant, f *store.Flow, c *store.Connection, attempt failedAttempt, cause error) {
	ctx := r.Context()
	slog.InfoContext(ctx, "upstream sign-in failed", "tenant", t.ID, "flow", f.ID, "connection", c.ID, "err", cause)
	if err := e.notice(ctx, t, f.ID, attempt, msgConnectionFailed(c.Name)); err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	e.afterCallback(w, r, t, f, "")
}

// afterCallback sends the browser back after a callback. In browser mode, the
// destination is the UI path of the flow. In native mode, it is the return_to of
// the flow with the one-time code, or with error=connection_failed if code is
// empty.
func (e *Engine) afterCallback(w http.ResponseWriter, r *http.Request, t *store.Tenant, f *store.Flow, code string) {
	if f.Mode != modeNative {
		seeOther(w, r, uiURL(t, f))
		return
	}
	extra := "error=connection_failed"
	if code != "" {
		extra = "code=" + url.QueryEscape(code)
	}
	u, ok := nativeReturn(f, extra)
	if !ok {
		httpx.WriteProblem(w, r, errNotBound)
		return
	}
	seeOther(w, r, u)
}

// handleConnectionStart is the start URL of a redirect node: GET
// /v1/flows/{flow_id}/connections/{connection_id}. In browser mode, the flow cookie
// (and the session cookie of a session flow) binds the request to the flow. In
// native mode, the query parameter start does: the system browser has no cookie of
// the flow (record 0032, items 26 and 55).
func (e *Engine) handleConnectionStart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	began := time.Now().UTC()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	start, native := r.URL.Query()["start"]
	var f *store.Flow
	var err error
	if native {
		f, err = e.loadNative(r, t, start[0])
	} else {
		// Without the flow cookie of the flow, the response is forbidden.
		f, err = e.load(r, t, false)
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if time.Now().After(f.ExpiresAt) {
		if err := e.expire(ctx, t, f.ID); err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrFlowExpired, ""))
		return
	}
	if f.State != stateActive || f.Step == nil {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrFlowNotActive, ""))
		return
	}
	d, err := decodeData(f)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	from := *f.Step
	c, err := e.offeredConnection(ctx, t, f, d, chi.URLParam(r, "connection_id"))
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	// A recent sign-in is necessary for a link in the settings flow (record 0023).
	// Without it, the flow goes to the step step_up, and the browser goes to the UI.
	if from == stepSettings {
		stepped, err := e.linkStepUp(r, t, f.ID)
		if err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
		if stepped {
			seeOther(w, r, uiURL(t, f))
			return
		}
	}
	secret := id.Secret(32)
	pending := &upstreamState{ConnectionID: c.ID, StateHash: id.Hash(secret), From: from, Name: c.Name}
	var authURL string
	if c.Type == connectors.TypeSAML {
		// RelayState holds the state value: the flow ID and the random part.
		sp, err := e.samlProvider(ctx, t, c)
		if err == nil {
			authURL, pending.RequestID, err = sp.AuthnRequest(f.ID + "." + secret)
		}
		if err != nil {
			e.connectionFailed(w, r, t, f, c, afterStart(from, began), err)
			return
		}
	} else {
		p, sc, err := e.socialConnection(t, c)
		if err != nil {
			e.connectionFailed(w, r, t, f, c, afterStart(from, began), err)
			return
		}
		pending.Nonce, pending.Verifier = id.Secret(32), id.Secret(32)
		sum := sha256.Sum256([]byte(pending.Verifier))
		authURL, err = p.AuthorizationURL(ctx, sc, social.Start{
			State: f.ID + "." + secret, Nonce: pending.Nonce, CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]),
			RedirectURI: callbackURL(t, c.ID),
		})
		if err != nil {
			e.connectionFailed(w, r, t, f, c, afterStart(from, began), err)
			return
		}
	}
	u, err := url.Parse(authURL)
	if err != nil || u.Host == "" || !(u.Scheme == "https" || (e.d.Dev && u.Scheme == "http")) {
		e.connectionFailed(w, r, t, f, c, afterStart(from, began), errors.New("the authorization URL of the module is not an https URL"))
		return
	}
	// A step-up asks the provider for a new sign-in (OpenID Connect Core 1.0,
	// section 3.1.2.1): a session at the provider does not confirm the person. The
	// ID token must then have a new auth_time (upstreamStepUp).
	if from == stepStepUp {
		q := u.Query()
		q.Set("max_age", "0")
		u.RawQuery = q.Encode()
		authURL = u.String()
	}
	err = e.d.Store.Tx(ctx, func(q *store.Q) error {
		f, err := q.GetFlowForUpdate(ctx, t.ID, f.ID)
		if err != nil {
			return err
		}
		d, err := decodeData(f)
		if err != nil {
			return err
		}
		// The start value works one time only, also for two starts at the same
		// time.
		if native {
			if f.Mode != modeNative || !startEqual(start[0], d.NativeStart) {
				return errStartInvalid
			}
		} else if err := checkBinding(r, t, f, false); err != nil {
			return err
		}
		if err := precheck(f, from, time.Now()); err != nil {
			if errors.Is(err, errExpired) {
				return httpx.E(httpx.ErrFlowExpired, "")
			}
			return err
		}
		// The step can have a different node at this time, for example after the
		// action back and a different domain.
		if !stepOffers(f, d, c) {
			return errNoNode
		}
		pending.StartedAt = time.Now().UTC()
		d.Upstream = pending
		d.Notice = nil
		// In native mode, the app waits for the return URI at the step
		// connection_return.
		if f.Mode == modeNative {
			d.NativeStart = ""
			next := stepConnectionReturn
			f.Step = &next
		}
		if f.Data, err = json.Marshal(d); err != nil {
			return err
		}
		return q.UpdateFlow(ctx, f)
	})
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	seeOther(w, r, authURL)
}

// errNoNode is the problem of a start URL of a connection that the flow does not
// offer at its current step.
var errNoNode = httpx.E(httpx.ErrNotFound, "the flow has no redirect node for the connection")

// offeredConnection returns the connection of the start URL if the current step of
// the flow has its redirect node:
//
//   - The step identifier of the sign_in and registration flows: each enabled
//     connection with a button.
//   - The step connection: the connection of the email domain.
//   - The step step_up: each enabled connection of the identity, if the step offers
//     the method connection (record 0032, item 75).
//   - The step settings in browser mode: each enabled connection with a button that
//     the identity does not have (record 0032, items 30 and 53).
//
// Else it returns not_found.
func (e *Engine) offeredConnection(ctx context.Context, t *store.Tenant, f *store.Flow, d *flowData, cid string) (*store.Connection, error) {
	if !id.HasPrefix(cid, id.Connection) || len(cid) > 64 {
		return nil, errNoNode
	}
	q := e.d.Store.Q()
	c, err := q.GetConnection(ctx, t.ID, cid)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !usable(f, c)) {
		return nil, errNoNode
	}
	if err != nil {
		return nil, err
	}
	if !stepOffers(f, d, c) {
		return nil, errNoNode
	}
	switch *f.Step {
	case stepStepUp:
		if !stepUpConnection(c) {
			return nil, errNoNode
		}
		ids, err := q.ListIdentityConnections(ctx, t.ID, d.IdentityID)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(ids, c.ID) {
			return nil, errNoNode
		}
	case stepSettings:
		ids, err := q.ListIdentityConnections(ctx, t.ID, d.IdentityID)
		if err != nil {
			return nil, err
		}
		if slices.Contains(ids, c.ID) {
			return nil, errNoNode
		}
	}
	return c, nil
}

// stepOffers tells if the current step of the flow can have the redirect node of
// the enabled connection c, from the data of the flow. At the step step_up, the
// caller also makes sure that the identity has an account at the connection. At the
// step settings, the caller makes sure that it has none.
func stepOffers(f *store.Flow, d *flowData, c *store.Connection) bool {
	if !redirectsAllowed(f, d) {
		return false
	}
	switch *f.Step {
	case stepIdentifier:
		return signInOrRegistration(f.Type) && c.Config.HasButton()
	case stepConnection:
		return d.Routed != nil && d.Routed.ConnectionID == c.ID
	case stepStepUp:
		return d.offers(methodConnection)
	case stepSettings:
		return f.Type == typeSettings && f.Mode == modeBrowser && c.Config.HasButton()
	}
	return false
}

// connectionOf reads the connection of the path. An unknown connection gives
// not_found.
func (e *Engine) connectionOf(r *http.Request, t *store.Tenant) (*store.Connection, error) {
	cid := chi.URLParam(r, "connection_id")
	if !id.HasPrefix(cid, id.Connection) || len(cid) > 64 {
		return nil, httpx.E(httpx.ErrNotFound, "")
	}
	c, err := e.d.Store.Q().GetConnection(r.Context(), t.ID, cid)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !connectors.Upstream(c.Type)) {
		return nil, httpx.E(httpx.ErrNotFound, "")
	}
	return c, err
}

// errNotBound is the problem of a callback that does not belong to the browser.
var errNotBound = httpx.E(httpx.ErrForbidden, "the request is not bound to a flow of the connection")

// maxCallbackBody is the maximum size of the body of the POST callback of a SAML
// connection. A SAML response can be larger than a Flow API request.
const maxCallbackBody = 2 * connectors.MaxSAMLResponse

// handleConnectionCallbackPost is the POST callback (response_mode=form_post, or the
// SAML HTTP-POST binding). The request does not have the flow cookie: it examines
// the state only (for SAML: RelayState and InResponseTo), keeps the values in the
// flow and sends the browser to the GET callback with a resume value.
func (e *Engine) handleConnectionCallbackPost(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	c, err := e.connectionOf(r, t)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	saml := c.Type == connectors.TypeSAML
	limit := int64(maxFlowBody)
	if saml {
		limit = maxCallbackBody
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := r.ParseForm(); err != nil {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "the body is not a valid form"))
		return
	}
	state, samlResponse, inResponseTo := r.PostForm.Get("state"), "", ""
	if saml {
		// An IdP-initiated response has no InResponseTo: it fails here.
		var found bool
		state, samlResponse = r.PostForm.Get("RelayState"), r.PostForm.Get("SAMLResponse")
		if inResponseTo, found = connectors.SAMLInResponseTo(samlResponse); !found {
			httpx.WriteProblem(w, r, errNotBound)
			return
		}
	}
	flowID, secret, ok := splitValue(state)
	if !ok {
		httpx.WriteProblem(w, r, errNotBound)
		return
	}
	resume := id.Secret(32)
	var f *store.Flow
	err = e.d.Store.Tx(ctx, func(q *store.Q) error {
		var err error
		f, err = q.GetFlowForUpdate(ctx, t.ID, flowID)
		if errors.Is(err, store.ErrNotFound) {
			return errNotBound
		}
		if err != nil {
			return err
		}
		d, err := decodeData(f)
		if err != nil {
			return err
		}
		up := d.Upstream
		if (f.Mode != modeBrowser && f.Mode != modeNative) || up == nil || up.Used || up.ConnectionID != c.ID ||
			!hashEqual(secret, up.StateHash) || time.Since(up.StartedAt) > upstreamMaxAge {
			return errNotBound
		}
		// A SAML response must answer the AuthnRequest of the flow. A native flow
		// never starts a SAML connection.
		if saml && (f.Mode != modeBrowser || up.RequestID == "" ||
			subtle.ConstantTimeCompare([]byte(inResponseTo), []byte(up.RequestID)) != 1) {
			return errNotBound
		}
		if f.State != stateActive || time.Now().After(f.ExpiresAt) {
			return nil
		}
		up.Used = true
		up.Kept = &keptCallback{ResumeHash: id.Hash(resume), ExpiresAt: time.Now().UTC().Add(keepCallback)}
		if saml {
			up.Kept.SAMLResponse = samlResponse
		} else {
			up.Kept.Code, up.Kept.Error = r.PostForm.Get("code"), r.PostForm.Get("error")
		}
		if len(up.Kept.Code) > 2048 || len(up.Kept.Error) > 256 {
			up.Kept.Code, up.Kept.Error = "", "invalid_request"
		}
		if f.Data, err = json.Marshal(d); err != nil {
			return err
		}
		return q.UpdateFlow(ctx, f)
	})
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	seeOther(w, r, callbackURL(t, c.ID)+"?resume="+url.QueryEscape(f.ID+"."+resume))
}

// handleConnectionCallback is the GET callback: the response of the provider in the
// query, or the resume value of a POST callback. In browser mode, the flow cookie
// must agree with the flow of the state. A native flow has no cookie in the system
// browser: the state, the used start value and the PKCE verifier of the step
// connection_return bind the sign-in to the app (record 0032, item 26).
func (e *Engine) handleConnectionCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	c, err := e.connectionOf(r, t)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	qv := r.URL.Query()
	resume := qv.Has("resume")
	raw := qv.Get("state")
	if resume {
		raw = qv.Get("resume")
	}
	flowID, secret, ok := splitValue(raw)
	if !ok {
		httpx.WriteProblem(w, r, errNotBound)
		return
	}
	f, err := e.d.Store.Q().GetFlow(ctx, t.ID, flowID)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, errNotBound)
		return
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	// The flow of the state must be the flow of the cookie (login CSRF).
	if (f.Mode != modeBrowser && f.Mode != modeNative) || (f.Mode == modeBrowser && checkBinding(r, t, f, false) != nil) {
		httpx.WriteProblem(w, r, errNotBound)
		return
	}
	// A browser flow of a session (the step-up) also needs that session. In native
	// mode, the submit of the step connection_return does this check.
	if f.Mode == modeBrowser {
		if err := e.checkSession(r, t, f); err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
	}
	// The risk engine evaluates the callback as a submit of the flow: a block of
	// the source also stops a sign-in through a connection.
	dec, err := e.d.Risk.Evaluate(ctx, t, risk.Input{Operation: risk.OpFlowSubmit, IP: httpx.ClientIP(r), FlowID: f.ID})
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	switch dec.Action {
	case risk.Block:
		var until *time.Time
		if !dec.Until.IsZero() {
			until = &dec.Until
		}
		httpx.WriteProblem(w, r, rateLimitedUntil(until, time.Now()))
		return
	case risk.Delay:
		if dec.Delay > 0 && !e.wait(ctx, dec.Delay) {
			return
		}
	}

	// Take the upstream state of the flow: each state and each resume value works
	// one time only.
	var up upstreamState
	var code, upstreamErr, samlResponse string
	var cause error
	err = e.d.Store.Tx(ctx, func(q *store.Q) error {
		var err error
		if f, err = q.GetFlowForUpdate(ctx, t.ID, flowID); err != nil {
			return err
		}
		if f.State != stateActive || f.Step == nil || time.Now().After(f.ExpiresAt) {
			return nil
		}
		d, err := decodeData(f)
		if err != nil {
			return err
		}
		cur := d.Upstream
		// No cookie binds a native callback to the flow. Thus only the correct
		// state or resume value can change the flow: else a request with the flow
		// ID could stop the sign-in of a different person.
		if f.Mode == modeNative && !cur.secretMatches(c.ID, secret, resume) {
			return errNotBound
		}
		switch {
		case cur == nil || cur.ConnectionID != c.ID || *f.Step != cur.waitStep(f):
			cause = errors.New("the flow has no sign-in through the connection")
		case !resume && c.Type == connectors.TypeSAML:
			cause = errors.New("a SAML response comes only through the POST callback")
		case resume && (cur.Kept == nil || time.Now().After(cur.Kept.ExpiresAt) || !hashEqual(secret, cur.Kept.ResumeHash)):
			cause = errors.New("the resume value is not correct or expired")
		case !resume && (cur.Used || !hashEqual(secret, cur.StateHash)):
			cause = errors.New("the state is not correct")
		case !resume && time.Since(cur.StartedAt) > upstreamMaxAge:
			cause = errors.New("the state expired")
		case !c.Enabled:
			cause = errors.New("the connection is disabled")
		}
		if cause == nil {
			up = *cur
			if resume {
				code, upstreamErr, samlResponse = cur.Kept.Code, cur.Kept.Error, cur.Kept.SAMLResponse
			} else {
				code, upstreamErr = qv.Get("code"), qv.Get("error")
			}
			// A native flow keeps the upstream state for the account of the
			// provider (upstreamKeep). The state and the resume value stay used.
			if f.Mode == modeNative {
				cur.Used, cur.Kept = true, nil
			} else {
				d.Upstream = nil
			}
		}
		if cause != nil {
			// The step of the redirect nodes shows the message. A flow at a step
			// without an upstream sign-in gets no message. The step settings gets
			// it only for a link that it started.
			if !atUpstream(f) || (*f.Step == stepSettings && (cur == nil || cur.from() != stepSettings)) {
				return nil
			}
			o := &op{e: e, ctx: ctx, q: q, t: t, f: f, d: d, now: time.Now().UTC()}
			if noticeStep(f) {
				d.Upstream = nil
			} else if err := o.toHome(); err != nil {
				return err
			}
			d.Notice = []message{msgConnectionFailed(c.Name)}
		}
		if f.Data, err = json.Marshal(d); err != nil {
			return err
		}
		return q.UpdateFlow(ctx, f)
	})
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if f.State != stateActive || up.ConnectionID == "" {
		if cause != nil {
			slog.InfoContext(ctx, "upstream sign-in failed", "tenant", t.ID, "flow", f.ID, "connection", c.ID, "err", cause)
		}
		e.afterCallback(w, r, t, f, "")
		return
	}
	if c.Type == connectors.TypeSAML {
		e.samlCallback(w, r, t, f, c, up, samlResponse)
		return
	}
	switch {
	case upstreamErr != "":
		e.connectionFailed(w, r, t, f, c, afterCallbackOf(up), errors.New("the provider gave the error "+errorName(upstreamErr)))
		return
	case code == "" || len(code) > 2048:
		e.connectionFailed(w, r, t, f, c, afterCallbackOf(up), errors.New("the callback has no valid code"))
		return
	}
	p, sc, err := e.socialConnection(t, c)
	if err != nil {
		e.connectionFailed(w, r, t, f, c, afterCallbackOf(up), err)
		return
	}
	acct, err := p.Complete(ctx, sc, social.Completion{Code: code, CodeVerifier: up.Verifier, Nonce: up.Nonce,
		RedirectURI: callbackURL(t, c.ID)})
	if err != nil {
		e.connectionFailed(w, r, t, f, c, afterCallbackOf(up), err)
		return
	}
	if f.Mode == modeNative {
		e.upstreamKeep(w, r, t, f, c, up, acct)
		return
	}
	e.upstreamResult(w, r, t, f, c, up, acct)
}

// samlCallback examines the SAML response that the POST callback kept, and continues
// the flow with the account. Each assertion ID works one time only. Only a browser
// flow starts a SAML connection.
func (e *Engine) samlCallback(w http.ResponseWriter, r *http.Request, t *store.Tenant, f *store.Flow, c *store.Connection, up upstreamState, samlResponse string) {
	ctx := r.Context()
	if f.Mode != modeBrowser {
		e.connectionFailed(w, r, t, f, c, afterCallbackOf(up), errors.New("a native flow does not use a SAML connection"))
		return
	}
	sp, err := e.samlProvider(ctx, t, c)
	if err != nil {
		e.connectionFailed(w, r, t, f, c, afterCallbackOf(up), err)
		return
	}
	use := func(assertionID string, expires time.Time) (bool, error) {
		return e.d.Store.Q().UseSAMLAssertion(ctx, t.ID, c.ID, assertionID, expires)
	}
	acct, err := sp.Complete(samlResponse, up.RequestID, use)
	if errors.Is(err, connectors.ErrSAMLSignature) {
		// The identity provider can have a new certificate: read its metadata again
		// and try one more time. A signature failure records no assertion ID.
		key, kerr := e.d.Keys.MasterKey().Open(c.PrivateKeyEnc, connectors.SecretAAD(t.ID, c.ID, connectors.SecretSAMLKey))
		if kerr == nil {
			if fresh, ok, _ := e.d.Connectors.SAML().Refresh(ctx, e.d.Upstream, t.Issuer, c, key); ok {
				acct, err = fresh.Complete(samlResponse, up.RequestID, use)
			}
		}
	}
	if err != nil {
		e.connectionFailed(w, r, t, f, c, afterCallbackOf(up), err)
		return
	}
	e.upstreamResult(w, r, t, f, c, up, acct)
}

// secretMatches tells if the state or the resume value of a callback is the value
// of the upstream state for the connection.
func (u *upstreamState) secretMatches(connectionID, secret string, resume bool) bool {
	switch {
	case u == nil || u.ConnectionID != connectionID:
		return false
	case resume:
		return u.Kept != nil && hashEqual(secret, u.Kept.ResumeHash)
	}
	return !u.Used && hashEqual(secret, u.StateHash)
}

// waitStep returns the step of the flow from the start to the callback: the step of
// the redirect node in browser mode, connection_return in native mode.
func (u *upstreamState) waitStep(f *store.Flow) string {
	if f.Mode == modeNative {
		return stepConnectionReturn
	}
	return u.from()
}

// errorName returns the OAuth error code of a callback for a log line: only
// letters, digits and "_", a maximum of 64 characters.
func errorName(v string) string {
	if len(v) > 64 {
		return "unknown"
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return "unknown"
		}
	}
	return v
}

// errUpstreamRace tells that a different flow linked the same account at the same
// time. The transaction rolls back.
var errUpstreamRace = errors.New("flow: a different flow linked the account at the same time")

// upstreamResult continues a browser flow with the account at the provider, and
// sends the browser to the UI. up is the upstream state of the callback.
func (e *Engine) upstreamResult(w http.ResponseWriter, r *http.Request, t *store.Tenant, f *store.Flow, c *store.Connection, up upstreamState, acct social.Account) {
	from := up.from()
	ip := httpx.ClientIP(r)
	ctx := audit.WithActor(r.Context(), audit.Actor{Type: audit.ActorAnonymous, IP: ip})
	var o *op
	err := e.d.Store.Tx(ctx, func(q *store.Q) error {
		f, err := q.GetFlowForUpdate(ctx, t.ID, f.ID)
		if err != nil {
			return err
		}
		if err := checkBinding(r, t, f, false); err != nil {
			return err
		}
		if err := precheck(f, from, time.Now()); err != nil {
			if errors.Is(err, errExpired) {
				return httpx.E(httpx.ErrFlowExpired, "")
			}
			return err
		}
		d, err := decodeData(f)
		if err != nil {
			return err
		}
		o = &op{e: e, r: r, ctx: ctx, q: q, t: t, f: f, d: d, now: time.Now().UTC(), ip: ip, status: http.StatusOK}
		if err := o.upstreamContinue(c, up, acct); err != nil {
			return err
		}
		// The messages of the result show at the step of the redirect nodes.
		if o.f.State == stateActive && noticeStep(o.f) && len(o.fb.step) > 0 {
			o.d.Notice, o.dirty = o.fb.step, true
		}
		if !o.dirty {
			return nil
		}
		if o.f.Data, err = json.Marshal(o.d); err != nil {
			return err
		}
		return q.UpdateFlow(ctx, o.f)
	})
	if errors.Is(err, errUpstreamRace) {
		e.connectionFailed(w, r, t, f, c, afterCallbackOf(up), err)
		return
	}
	var he *httpx.Error
	if errors.As(err, &he) && (he.Code == httpx.ErrFlowExpired || he.Code == httpx.ErrFlowNotActive || he.Code == httpx.ErrStepMismatch) {
		// The flow changed during the call to the provider.
		seeOther(w, r, uiURL(t, f))
		return
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	for _, fn := range o.after {
		fn()
	}
	if o.token != "" && o.sess != nil {
		session.SetCookie(w, t, o.token, o.sess.ExpiresAt)
	}
	if o.deviceCookie != "" {
		device.SetCookie(w, t, o.deviceCookie, o.deviceExpires)
	}
	seeOther(w, r, uiURL(t, o.f))
}

// upstreamContinue continues the flow with the account at the provider. up is the
// upstream state of the sign-in. The result is one of these:
//
//   - A sign-in or a registration after the steps identifier and connection
//   - A factor of the step step_up
//   - A link after the step settings
func (o *op) upstreamContinue(c *store.Connection, up upstreamState, acct social.Account) error {
	o.d.Routed = nil
	// The start used the start value of a native flow. If the flow returns to the
	// step of the redirect nodes, the nodes need a new value (record 0032, item 55).
	if o.f.Mode == modeNative && o.f.ReturnTo != nil {
		o.d.NativeStart = id.Secret(32)
	}
	switch up.from() {
	case stepStepUp:
		return o.upstreamStepUp(c, up, acct)
	case stepSettings:
		return o.upstreamLink(c, acct)
	}
	// The messages of the result show at the identifier step.
	next := stepIdentifier
	o.f.Step = &next
	return o.upstreamSignIn(c, acct)
}

// upstreamStepUp adds the upstream sign-in as a factor of the step step_up (record
// 0032, item 75). The account at the provider must belong to the identity of the
// flow, and the person must have signed in at the provider after the start
// (freshSignIn). Else the step gets error.connection_failed.
func (o *op) upstreamStepUp(c *store.Connection, up upstreamState, acct social.Account) error {
	o.d.Upstream, o.dirty = nil, true
	if !stepUpConnection(c) {
		_ = o.upstreamFailed(c, "the connection does not confirm a step-up")
		return o.toChoice()
	}
	if !freshSignIn(acct, up.StartedAt) {
		_ = o.upstreamFailed(c, "the ID token has no auth_time after the start of the step-up")
		return o.toChoice()
	}
	cred, err := o.q.GetConnectionCredential(o.ctx, o.t.ID, c.ID, acct.Subject)
	if errors.Is(err, store.ErrNotFound) || (err == nil && cred.IdentityID != o.d.IdentityID) {
		_ = o.upstreamFailed(c, "the account at the provider does not belong to the identity of the flow")
		return o.toChoice()
	}
	if err != nil {
		return err
	}
	if err := o.q.UpdateCredentialUse(o.ctx, o.t.ID, cred.ID, cred.Data, o.now); err != nil {
		return err
	}
	o.addFactor(methodConnection, upstreamAMR(c, acct), false)
	return o.factorDone()
}

// upstreamClockSkew is the permitted difference between the clock of a provider and
// the clock of OathID for auth_time.
const upstreamClockSkew = time.Minute

// stepUpConnection tells if the connection can confirm a step-up: an enabled OpenID
// Connect connection. Its ID token gives auth_time. An OAuth 2.0 provider gives no
// time of the sign-in, thus a session at that provider cannot be told from a new
// sign-in.
func stepUpConnection(c *store.Connection) bool {
	return c.Enabled && c.Type == "oidc" && connectors.SocialModule(c.Type) != ""
}

// freshSignIn tells if the claim auth_time of the account (OpenID Connect Core 1.0,
// section 2) is not before started. The start of a step-up sends max_age=0, thus the
// provider must give auth_time.
func freshSignIn(acct social.Account, started time.Time) bool {
	v, ok := acct.Claims["auth_time"].(float64)
	if !ok || v <= 0 {
		return false
	}
	return !time.Unix(int64(v), 0).Before(started.Add(-upstreamClockSkew))
}

// upstreamFailed adds error.connection_failed to the step of the redirect nodes.
func (o *op) upstreamFailed(c *store.Connection, cause string) error {
	slog.InfoContext(o.ctx, "upstream sign-in failed", "tenant", o.t.ID, "flow", o.f.ID, "connection", c.ID, "err", cause)
	o.fb.step = append(o.fb.step, msgConnectionFailed(c.Name))
	return nil
}

// upstreamSignIn signs in the identity of the account, or registers a new identity
// for the account (record 0032, item 12).
func (o *op) upstreamSignIn(c *store.Connection, acct social.Account) error {
	o.d.Upstream, o.dirty = nil, true
	if acct.Subject == "" || len(acct.Subject) > 255 {
		return o.upstreamFailed(c, "the account has no valid subject")
	}
	cred, err := o.q.GetConnectionCredential(o.ctx, o.t.ID, c.ID, acct.Subject)
	if errors.Is(err, store.ErrNotFound) {
		return o.upstreamRegister(c, acct)
	}
	if err != nil {
		return err
	}
	// A subsequent sign-in with the same connection and subject uses the same
	// identity.
	ident, err := o.q.GetIdentity(o.ctx, o.t.ID, cred.IdentityID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && ident.State != "active") {
		return o.upstreamFailed(c, "the identity is not active")
	}
	if err != nil {
		return err
	}
	if err := o.q.UpdateCredentialUse(o.ctx, o.t.ID, cred.ID, cred.Data, o.now); err != nil {
		return err
	}
	o.d.IdentityID = ident.ID
	o.d.setIdentifier(identifierOf(ident))
	o.d.PasskeyGet, o.d.PasskeyGetOptions = nil, nil
	o.addFactor(methodConnection, upstreamAMR(c, acct), false)
	// A second factor of the identity follows as after each first factor.
	return o.factorDone()
}

// rfc8176 are the AMR values of RFC 8176, section 2.
var rfc8176 = map[string]bool{
	"face": true, "fpt": true, "geo": true, "hwk": true, "iris": true, "kba": true, "mca": true, "mfa": true,
	"otp": true, "pin": true, "pop": true, "pwd": true, "rba": true, "retina": true, "sc": true, "sms": true,
	"swk": true, "tel": true, "user": true, "vbm": true, "wia": true,
}

// upstreamAMR returns the AMR values of the provider that RFC 8176 registers, except
// mfa, else none (record 0032, item 74). OathID sets mfa from the factors of the flow
// only: the upstream sign-in gives AAL1. A SAML 2.0 account gives no AMR values: its
// claims are attributes of the identity provider.
func upstreamAMR(c *store.Connection, acct social.Account) []string {
	out := []string{}
	if c.Type == connectors.TypeSAML {
		return out
	}
	list, _ := acct.Claims["amr"].([]any)
	for _, v := range list {
		if s, ok := v.(string); ok && rfc8176[s] && s != "mfa" {
			out = appendNew(out, s)
		}
	}
	return out
}

// mapTraits returns the traits of a new identity from the claims, through the map
// of the connection from a trait to a claim. A claim without a value gives no trait.
func mapTraits(c *store.Connection, claims map[string]any) map[string]any {
	mapping := c.Config.Mapping
	if len(mapping) == 0 {
		mapping = connectors.DefaultMapping()
	}
	traits := map[string]any{}
	for trait, claim := range mapping {
		v, ok := claims[claim]
		if !ok || v == nil {
			continue
		}
		if s, isString := v.(string); isString {
			if s = strings.TrimSpace(s); s == "" {
				continue
			}
			v = s
		}
		traits[trait] = v
	}
	return traits
}

// upstreamProved returns the email address of the account that the provider
// proved, normalized, or an empty string. The address becomes a verified identifier
// only if the connection trusts the email claim of its provider and the provider
// marks the address as verified (record 0032, item 12).
func upstreamProved(c *store.Connection, acct social.Account) string {
	if !c.TrustEmailVerified {
		return ""
	}
	if marked, _ := acct.Claims["email_verified"].(bool); !marked {
		return ""
	}
	email, _ := acct.Claims["email"].(string)
	norm, err := identity.NormalizeEmail(email)
	if err != nil {
		return ""
	}
	return norm
}

// accountExists adds error.connection_account_exists to the step. After this message
// from the connection of an email domain, the domain routing of the connection does
// not apply in the flow (record 0032, item 30). Thus the person can sign in with a
// method of the identity. The sign_in flow keeps the account keep for a link after
// that sign-in (connection_link.go). keep replaces the kept account of an earlier
// upstream sign-in. A nil keep keeps no account.
func (o *op) accountExists(c *store.Connection, keep *linkableAccount) {
	o.fb.step = append(o.fb.step, msgConnectionAccountExists(c.Name))
	o.d.Unrouted = appendNew(o.d.Unrouted, c.ID)
	if o.f.Type == typeSignIn {
		o.d.Linkable = keep
	}
}

// upstreamTaken tells if an identifier of an upstream registration belongs to a
// different identity (record 0032, item 12):
//
//   - An address of a different identity stops the registration: an owned
//     identifier (store.Identifier.Owned, store.FindSignInIdentifier). OathID never
//     links an account automatically.
//   - An identifier that is not owned (from a hook, a connection or the profile
//     step) does not stop a registration that proves the address (proved is
//     true). The registration takes the address, as after a code
//     (identity.RemoveUnproved).
//   - It stops a registration that does not prove the address. In this release,
//     the primary key of the store keeps one row for each address (migration
//     0009). Thus two identities cannot have the same unverified address yet.
//
// If the identifier stops the registration, upstreamTaken returns the identity of the
// identifier.
func (o *op) upstreamTaken(typ, value string, proved bool) (string, bool, error) {
	if idf, err := o.q.FindSignInIdentifier(o.ctx, o.t.ID, typ, value); err == nil {
		return idf.IdentityID, true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", false, err
	}
	if proved {
		return "", false, nil
	}
	if idf, err := o.q.FindIdentifier(o.ctx, o.t.ID, typ, value); err == nil {
		return idf.IdentityID, true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", false, err
	}
	return "", false, nil
}

// upstreamRegister makes the identity of an account at a provider: the traits from
// the claims, a credential of the type connection, and the session. If the traits do
// not have a necessary trait of the schema, the profile step comes before the
// identity (record 0032, items 28 and 74). The before_registration hook runs one
// time, before the step.
func (o *op) upstreamRegister(c *store.Connection, acct social.Account) error {
	// As the identifier step: with the sign-in form uniform, the sign_in flow does
	// not register.
	if o.f.Type == typeSignIn && (!o.d.Def.RegistrationEnabled || o.uniform()) {
		return o.upstreamFailed(c, "the flow does not register new identities")
	}
	schemaID := o.d.Def.SchemaID
	if schemaID == "" {
		schemaID = store.DefaultSchemaID
	}
	sch, err := o.q.GetSchema(o.ctx, o.t.ID, schemaID)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(mapTraits(c, acct.Claims))
	if err != nil {
		return err
	}
	if raw, err = identity.NormalizeTraits(sch, raw); err != nil {
		return o.upstreamFailed(c, "the traits are not valid")
	}
	// A missing necessary trait does not stop the registration: the profile step
	// shows an input for it. Each other error of the traits stops it.
	if _, ok, err := identity.Missing(sch, raw); err != nil || !ok {
		return o.upstreamFailed(c, "the traits do not agree with the identity schema")
	}
	idents, err := identity.Identifiers(sch, raw)
	if err != nil {
		return o.upstreamFailed(c, "the identifiers are not valid")
	}
	// The identifiers of the account have the source connection. Only a proved
	// email address is verified. Each other identifier is unverified: it gives no
	// sign-in with a code, a link or a password, and a person who proves the address
	// takes it.
	proved := upstreamProved(c, acct)
	// SAML 2.0 has no mark for a verified address. The assertion of the identity
	// provider is signed: with trust_email_verified, the connection trusts the email
	// addresses that its identity provider gives (record 0032, item 12). The default
	// of a SAML connection is false.
	samlTrusted := c.Type == connectors.TypeSAML && c.TrustEmailVerified
	var verified []identity.IdentifierRef
	sources := map[identity.IdentifierRef]string{}
	for _, idf := range idents {
		ref := identity.IdentifierRef{Type: idf.Type, Value: idf.Value}
		sources[ref] = store.IdentifierSourceConnection
		isProved := idf.Type == identity.TypeEmail && (idf.Value == proved || samlTrusted)
		if isProved {
			verified = append(verified, ref)
		}
		owner, taken, err := o.upstreamTaken(idf.Type, idf.Value, isProved)
		if err != nil {
			return err
		}
		if taken {
			o.accountExists(c, &linkableAccount{ConnectionID: c.ID, Name: c.Name, Subject: acct.Subject,
				Account: idf.Value, IdentityID: owner})
			return nil
		}
	}
	// The hook cannot change the email address of the account.
	trait, err := o.identifierTrait(schemaID, identity.TypeEmail)
	if err != nil {
		return err
	}
	var values map[string]any
	if err := json.Unmarshal(raw, &values); err != nil {
		return err
	}
	email, _ := values[trait].(string)
	raw, source, ok, err := o.beforeRegistration(schemaID, raw, trait, identity.TypeEmail, email, store.IdentifierSourceConnection, o.hookContext())
	if err != nil || !ok {
		return err
	}
	acc := &upstreamAccount{ConnectionID: c.ID, Name: c.Name, Subject: acct.Subject, Source: store.IdentifierSourcePerson,
		AMR: upstreamAMR(c, acct)}
	for ref, src := range sources {
		acc.Identifiers = append(acc.Identifiers, upstreamIdentifier{Type: ref.Type, Value: ref.Value, Source: src,
			Verified: slices.Contains(verified, ref)})
	}
	// An identifier that the hook added has the source hook.
	if source != store.IdentifierSourceConnection {
		added, err := identity.Identifiers(sch, raw)
		if err != nil {
			return o.upstreamFailed(c, "the identifiers are not valid")
		}
		for _, idf := range added {
			if _, found := sources[identity.IdentifierRef{Type: idf.Type, Value: idf.Value}]; !found {
				acc.Identifiers = append(acc.Identifiers, upstreamIdentifier{Type: idf.Type, Value: idf.Value, Source: source})
			}
		}
	}
	slices.SortFunc(acc.Identifiers, func(a, b upstreamIdentifier) int { return strings.Compare(a.Type+":"+a.Value, b.Type+":"+b.Value) })
	waiting, err := o.awaitProfile(pendingConnection, schemaID, raw)
	if err != nil {
		return err
	}
	if waiting {
		o.d.UpstreamAccount = acc
		o.d.PasskeyGet, o.d.PasskeyGetOptions = nil, nil
		return nil
	}
	// The profile step cannot show a necessary trait. An example is a trait of the
	// type object in an earlier schema.
	if missing, ok, err := identity.Missing(sch, raw); err == nil && ok && len(missing) > 0 {
		slog.InfoContext(o.ctx, "upstream sign-in failed", "tenant", o.t.ID, "flow", o.f.ID, "connection", c.ID,
			"err", "the profile step cannot show a necessary trait")
		o.fb.step = append(o.fb.step, msgConnectionTraitsMissing(c.Name))
		return nil
	}
	return o.createUpstream(c, schemaID, raw, acc)
}

// finishUpstream makes the identity of an upstream registration after the profile
// step. traits are the traits with the values of the step.
//
//   - An identifier from the step that a different identity has gives the error
//     identifier_taken: the step marks the inputs of the identifiers.
//   - A connection that is not enabled at this time, or an account that a different
//     flow linked during the step, stops the registration. The flow goes back to the
//     identifier step with error.connection_failed, as after a callback.
//   - Each other refusal gives the step message, and the flow stays at the step.
func finishUpstream(o *op, traits json.RawMessage) error {
	acc, p := o.d.UpstreamAccount, o.d.Profile
	if acc == nil || !p.pending() {
		return httpx.E(httpx.ErrFlowNotActive, "")
	}
	c, err := o.q.GetConnection(o.ctx, o.t.ID, acc.ConnectionID)
	if errors.Is(err, store.ErrNotFound) {
		slog.InfoContext(o.ctx, "upstream sign-in failed", "tenant", o.t.ID, "flow", o.f.ID, "connection", acc.ConnectionID,
			"err", "the connection does not exist")
		return o.dropUpstream(acc.Name)
	}
	if err != nil {
		return err
	}
	if !c.Enabled || !connectors.Upstream(c.Type) {
		slog.InfoContext(o.ctx, "upstream sign-in failed", "tenant", o.t.ID, "flow", o.f.ID, "connection", c.ID,
			"err", "the connection is not enabled")
		return o.dropUpstream(c.Name)
	}
	if err := o.stepIdentifiersFree(p.SchemaID, traits, acc); err != nil {
		return err
	}
	// The savepoint removes the identity if a different flow linked the account.
	err = o.q.Savepoint(o.ctx, func(*store.Q) error { return o.createUpstream(c, p.SchemaID, traits, acc) })
	if errors.Is(err, errUpstreamRace) {
		slog.InfoContext(o.ctx, "upstream sign-in failed", "tenant", o.t.ID, "flow", o.f.ID, "connection", c.ID, "err", err.Error())
		return o.dropUpstream(c.Name)
	}
	if err != nil {
		return err
	}
	if o.d.UpstreamAccount != nil {
		// createUpstream added the message of the refusal.
		o.status = http.StatusBadRequest
	}
	return nil
}

// stepIdentifiersFree makes sure that no identity has an identifier that the
// profile step added to the traits. Else it returns the error identifier_taken.
func (o *op) stepIdentifiersFree(schemaID string, traits json.RawMessage, acc *upstreamAccount) error {
	sch, err := o.q.GetSchema(o.ctx, o.t.ID, schemaID)
	if err != nil {
		return err
	}
	idents, err := identity.Identifiers(sch, traits)
	if err != nil {
		return err
	}
	for _, idf := range idents {
		if slices.ContainsFunc(acc.Identifiers, func(a upstreamIdentifier) bool { return a.Type == idf.Type && a.Value == idf.Value }) {
			continue
		}
		if _, err := o.q.FindIdentifier(o.ctx, o.t.ID, idf.Type, idf.Value); err == nil {
			return httpx.E(httpx.ErrIdentifierTaken, "")
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	return nil
}

// dropUpstream stops a pending upstream registration: the flow goes back to the
// identifier step with error.connection_failed, and keeps no account and no traits.
func (o *op) dropUpstream(name string) error {
	next := stepIdentifier
	o.f.Step = &next
	o.d.UpstreamAccount, o.d.Profile = nil, nil
	o.d.Notice = []message{msgConnectionFailed(name)}
	o.dirty = true
	// The identifier step of the sign_in flow gets new passkey options.
	if o.f.Type == typeSignIn && o.d.has(methodPasskey) {
		if err := o.e.beginLogin(o.t, o.d); err != nil {
			slog.WarnContext(o.ctx, "passkey options not available", "tenant", o.t.ID, "err", err)
		}
	}
	return nil
}

// createUpstream makes the identity of an upstream registration with the traits raw
// of the schema, the credential of the type connection and the session. If OathID
// cannot make the identity, the step gets the message of the refusal, and the flow
// keeps the pending registration.
func (o *op) createUpstream(c *store.Connection, schemaID string, raw json.RawMessage, acc *upstreamAccount) (err error) {
	// After an error, the caller rolls back the identity: the marker goes too.
	defer func() {
		if err != nil {
			o.created = ""
		}
	}()
	verified, sources := acc.params()
	hctx := o.hookContext()
	// A proved address takes an unverified identifier of the same value from a
	// different identity. The savepoint keeps that identifier if the identity
	// cannot be made.
	var ident *store.Identity
	err = o.q.Savepoint(o.ctx, func(q *store.Q) error {
		for _, ref := range verified {
			if _, err := identity.RemoveUnproved(o.ctx, q, o.t.ID, ref.Type, ref.Value, o.f.ID, false); err != nil {
				return err
			}
		}
		var err error
		ident, err = identity.Create(o.ctx, q, o.t.ID, identity.CreateParams{
			SchemaID: schemaID, Traits: raw, Verified: verified, Source: acc.Source, Sources: sources,
		})
		return err
	})
	if err != nil {
		var he *httpx.Error
		switch {
		case errors.As(err, &he) && he.Code == httpx.ErrIdentifierTaken:
			// A different flow can register the same account at the same time. Then
			// the account has a link: the person tries again and signs in.
			if _, err := o.q.GetConnectionCredential(o.ctx, o.t.ID, c.ID, acc.Subject); err == nil {
				return errUpstreamRace
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			o.accountExists(c, nil)
			return nil
		case errors.As(err, &he):
			return o.upstreamFailed(c, "the identity does not agree with the identity schema")
		}
		return err
	}
	o.created = ident.ID
	// After a refusal, the error rolls back the transaction or the savepoint of
	// the caller, with the identity.
	if ok, err := o.mayWriteCredential(ident.ID); err != nil || !ok {
		if err != nil {
			return err
		}
		return errCredentialRefused
	}
	data, err := json.Marshal(store.ConnectionData{ConnectionID: c.ID})
	if err != nil {
		return err
	}
	cred := &store.Credential{TenantID: o.t.ID, ID: id.New(id.Credential), IdentityID: ident.ID, Type: store.CredentialConnection,
		Data: data}
	if err := o.q.CreateCredential(o.ctx, cred); err != nil {
		return err
	}
	if err := o.q.CreateConnectionAccount(o.ctx, o.t.ID, c.ID, acc.Subject, cred.ID); err != nil {
		if errors.Is(err, store.ErrDuplicate) {
			return errUpstreamRace
		}
		return err
	}
	o.d.IdentityID, o.d.Registered, o.d.Registration = ident.ID, true, false
	o.d.setIdentifier(identifierOf(ident))
	o.d.PasskeyGet, o.d.PasskeyGetOptions = nil, nil
	// The identity has the traits and the values of the profile step. The flow
	// keeps no copy.
	o.d.UpstreamAccount = nil
	if o.d.Profile.pending() {
		o.d.Profile = &profileState{Done: true}
	}
	if err := o.credentialChanged(true, cred); err != nil {
		return err
	}
	o.addFactor(methodConnection, acc.AMR, false)
	if o.e.d.Hooks != nil {
		traits := ident.Traits
		o.after = append(o.after, func() { o.e.d.Hooks.AfterRegistration(o.t, ident.ID, traits, hctx) })
	}
	if err := o.authenticate(ident.ID); err != nil {
		return err
	}
	if o.d.Def.PasskeyEnrollment == "offer" && o.d.has(methodPasskey) {
		if err := o.e.beginRegistration(o.t, o.d, nil); err != nil {
			slog.WarnContext(o.ctx, "passkey enrollment not available", "tenant", o.t.ID, "err", err)
		} else {
			next := stepPasskeyEnroll
			o.f.Step = &next
			return nil
		}
	}
	return o.complete()
}
