package flow

import (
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
//     for each enabled connection of the tenant. Its URL is the start URL.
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
// (connectors.SAMLSP.Complete).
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
	// Used tells that a POST callback used the state.
	Used bool `json:"used,omitempty"`
	// Kept holds the values of a POST callback until the GET callback.
	Kept *keptCallback `json:"kept,omitempty"`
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

// The labels and messages of the connections.
var (
	msgConnectionAccountExists = message{Key: "error.connection_account_exists",
		Text: "An account with this email address exists. Sign in with a different method.", Type: "error"}
)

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

// viewIdentifier reads the enabled connections of the tenant for the redirect
// nodes. Only the sign_in and registration flows in browser mode have them.
func viewIdentifier(v *viewCtx) error {
	if v.f.Mode != modeBrowser || (v.f.Type != typeSignIn && v.f.Type != typeRegistration) {
		return nil
	}
	cs, err := v.e.d.Store.Q().ListEnabledConnections(v.ctx, v.t.ID)
	if err != nil {
		return err
	}
	base := strings.TrimRight(v.t.Issuer, "/") + "/v1/flows/" + v.f.ID + "/connections/"
	v.d.connections = v.d.connections[:0]
	for _, c := range cs {
		if !connectors.Upstream(c.Type) {
			continue
		}
		provider := c.Type
		if p := c.PresetName(); p != "" {
			provider = p
		}
		v.d.connections = append(v.d.connections, connectionNode{ID: c.ID, Name: c.Name, Provider: provider, URL: base + c.ID})
	}
	return nil
}

// redirectNodes returns a redirect node for each connection of the view.
func redirectNodes(d *flowData) []node {
	out := make([]node, 0, len(d.connections))
	for _, c := range d.connections {
		l := label{Key: "button.connection", Text: "Continue with " + c.Name, Context: map[string]any{"name": c.Name}}
		out = append(out, node{Type: "redirect", Name: "connection", Value: c.ID, URL: c.URL, Provider: c.Provider, Label: &l})
	}
	return out
}

// callbackURL returns the redirect URI of a connection.
func callbackURL(t *store.Tenant, connectionID string) string {
	return strings.TrimRight(t.Issuer, "/") + "/v1/connections/" + connectionID + "/callback"
}

// uiURL returns the UI path of the flow after a callback.
func uiURL(t *store.Tenant, f *store.Flow) string {
	path := "/sign-in"
	if f.Type == typeRegistration {
		path = "/registration"
	}
	return strings.TrimRight(t.UIURL, "/") + path + "?flow=" + url.QueryEscape(f.ID)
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

// notice adds the step messages to the flow, and removes its upstream state. The
// flow shows the messages at the identifier step.
func (e *Engine) notice(ctx context.Context, t *store.Tenant, flowID string, msgs ...message) error {
	return e.d.Store.Tx(ctx, func(q *store.Q) error {
		f, err := q.GetFlowForUpdate(ctx, t.ID, flowID)
		if err != nil {
			return err
		}
		if f.State != stateActive || f.Step == nil || *f.Step != stepIdentifier {
			return nil
		}
		d, err := decodeData(f)
		if err != nil {
			return err
		}
		d.Upstream, d.Notice = nil, msgs
		if f.Data, err = json.Marshal(d); err != nil {
			return err
		}
		return q.UpdateFlow(ctx, f)
	})
}

// connectionFailed logs the cause, adds error.connection_failed to the flow and
// sends the browser to the UI. The cause must not contain personal data.
func (e *Engine) connectionFailed(w http.ResponseWriter, r *http.Request, t *store.Tenant, f *store.Flow, c *store.Connection, cause error) {
	ctx := r.Context()
	slog.InfoContext(ctx, "upstream sign-in failed", "tenant", t.ID, "flow", f.ID, "connection", c.ID, "err", cause)
	if err := e.notice(ctx, t, f.ID, msgConnectionFailed(c.Name)); err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	seeOther(w, r, uiURL(t, f))
}

// handleConnectionStart is the start URL of a redirect node: GET
// /v1/flows/{flow_id}/connections/{connection_id}.
func (e *Engine) handleConnectionStart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	// Without the flow cookie of the flow, the response is forbidden.
	f, err := e.load(r, t, false)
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
	// The flow has a redirect node only at the identifier step of a browser flow.
	if f.Mode != modeBrowser || (f.Type != typeSignIn && f.Type != typeRegistration) || *f.Step != stepIdentifier {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrNotFound, "the flow has no redirect node for the connection"))
		return
	}
	c, err := e.d.Store.Q().GetConnection(ctx, t.ID, chi.URLParam(r, "connection_id"))
	if errors.Is(err, store.ErrNotFound) || (err == nil && (!c.Enabled || !connectors.Upstream(c.Type))) {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrNotFound, "the flow has no redirect node for the connection"))
		return
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	secret := id.Secret(32)
	start := &upstreamState{ConnectionID: c.ID, StateHash: id.Hash(secret), StartedAt: time.Now().UTC()}
	var authURL string
	if c.Type == connectors.TypeSAML {
		// RelayState holds the state value: the flow ID and the random part.
		sp, err := e.samlProvider(ctx, t, c)
		if err == nil {
			authURL, start.RequestID, err = sp.AuthnRequest(f.ID + "." + secret)
		}
		if err != nil {
			e.connectionFailed(w, r, t, f, c, err)
			return
		}
	} else {
		p, sc, err := e.socialConnection(t, c)
		if err != nil {
			e.connectionFailed(w, r, t, f, c, err)
			return
		}
		start.Nonce, start.Verifier = id.Secret(32), id.Secret(32)
		sum := sha256.Sum256([]byte(start.Verifier))
		authURL, err = p.AuthorizationURL(ctx, sc, social.Start{
			State: f.ID + "." + secret, Nonce: start.Nonce, CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]),
			RedirectURI: callbackURL(t, c.ID),
		})
		if err != nil {
			e.connectionFailed(w, r, t, f, c, err)
			return
		}
	}
	if u, err := url.Parse(authURL); err != nil || u.Host == "" || !(u.Scheme == "https" || (e.d.Dev && u.Scheme == "http")) {
		e.connectionFailed(w, r, t, f, c, errors.New("the authorization URL of the module is not an https URL"))
		return
	}
	err = e.d.Store.Tx(ctx, func(q *store.Q) error {
		f, err := q.GetFlowForUpdate(ctx, t.ID, f.ID)
		if err != nil {
			return err
		}
		if err := checkBinding(r, t, f, false); err != nil {
			return err
		}
		if err := precheck(f, stepIdentifier, time.Now()); err != nil {
			if errors.Is(err, errExpired) {
				return httpx.E(httpx.ErrFlowExpired, "")
			}
			return err
		}
		d, err := decodeData(f)
		if err != nil {
			return err
		}
		d.Upstream = start
		d.Notice = nil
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
		if f.Mode != modeBrowser || up == nil || up.Used || up.ConnectionID != c.ID || !hashEqual(secret, up.StateHash) ||
			time.Since(up.StartedAt) > upstreamMaxAge {
			return errNotBound
		}
		// A SAML response must answer the AuthnRequest of the flow.
		if saml && (up.RequestID == "" || subtle.ConstantTimeCompare([]byte(inResponseTo), []byte(up.RequestID)) != 1) {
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
// query, or the resume value of a POST callback.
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
	if f.Mode != modeBrowser || checkBinding(r, t, f, false) != nil {
		httpx.WriteProblem(w, r, errNotBound)
		return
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
		switch {
		case *f.Step != stepIdentifier || cur == nil || cur.ConnectionID != c.ID:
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
		}
		d.Upstream = nil
		// The identifier step shows the message. A flow at a different step gets no
		// message.
		if cause != nil && *f.Step == stepIdentifier {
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
		seeOther(w, r, uiURL(t, f))
		return
	}
	if c.Type == connectors.TypeSAML {
		e.samlCallback(w, r, t, f, c, up, samlResponse)
		return
	}
	switch {
	case upstreamErr != "":
		e.connectionFailed(w, r, t, f, c, errors.New("the provider gave the error "+errorName(upstreamErr)))
		return
	case code == "" || len(code) > 2048:
		e.connectionFailed(w, r, t, f, c, errors.New("the callback has no valid code"))
		return
	}
	p, sc, err := e.socialConnection(t, c)
	if err != nil {
		e.connectionFailed(w, r, t, f, c, err)
		return
	}
	acct, err := p.Complete(ctx, sc, social.Completion{Code: code, CodeVerifier: up.Verifier, Nonce: up.Nonce,
		RedirectURI: callbackURL(t, c.ID)})
	if err != nil {
		e.connectionFailed(w, r, t, f, c, err)
		return
	}
	e.upstreamResult(w, r, t, f, c, acct)
}

// samlCallback examines the SAML response that the POST callback kept, and continues
// the flow with the account. Each assertion ID works one time only.
func (e *Engine) samlCallback(w http.ResponseWriter, r *http.Request, t *store.Tenant, f *store.Flow, c *store.Connection, up upstreamState, samlResponse string) {
	ctx := r.Context()
	sp, err := e.samlProvider(ctx, t, c)
	if err != nil {
		e.connectionFailed(w, r, t, f, c, err)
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
		e.connectionFailed(w, r, t, f, c, err)
		return
	}
	e.upstreamResult(w, r, t, f, c, acct)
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

// upstreamResult continues the flow with the account at the provider, and sends the
// browser to the UI.
func (e *Engine) upstreamResult(w http.ResponseWriter, r *http.Request, t *store.Tenant, f *store.Flow, c *store.Connection, acct social.Account) {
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
		if err := precheck(f, stepIdentifier, time.Now()); err != nil {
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
		if err := o.upstreamSignIn(c, acct); err != nil {
			return err
		}
		// The messages of the result show at the identifier step.
		if o.f.State == stateActive && o.f.Step != nil && *o.f.Step == stepIdentifier && len(o.fb.step) > 0 {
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
		e.connectionFailed(w, r, t, f, c, err)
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

// upstreamFailed adds error.connection_failed to the identifier step.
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
func (o *op) upstreamTaken(typ, value string, proved bool) (bool, error) {
	if _, err := o.q.FindSignInIdentifier(o.ctx, o.t.ID, typ, value); err == nil {
		return true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	if proved {
		return false, nil
	}
	if _, err := o.q.FindIdentifier(o.ctx, o.t.ID, typ, value); err == nil {
		return true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	return false, nil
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
		taken, err := o.upstreamTaken(idf.Type, idf.Value, isProved)
		if err != nil {
			return err
		}
		if taken {
			o.fb.step = append(o.fb.step, msgConnectionAccountExists)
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
func (o *op) createUpstream(c *store.Connection, schemaID string, raw json.RawMessage, acc *upstreamAccount) error {
	verified, sources := acc.params()
	hctx := o.hookContext()
	// A proved address takes an unverified identifier of the same value from a
	// different identity. The savepoint keeps that identifier if the identity
	// cannot be made.
	var ident *store.Identity
	err := o.q.Savepoint(o.ctx, func(q *store.Q) error {
		for _, ref := range verified {
			if _, err := identity.RemoveUnproved(o.ctx, q, o.t.ID, ref.Type, ref.Value, o.f.ID); err != nil {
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
			o.fb.step = append(o.fb.step, msgConnectionAccountExists)
			return nil
		case errors.As(err, &he):
			return o.upstreamFailed(c, "the identity does not agree with the identity schema")
		}
		return err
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
