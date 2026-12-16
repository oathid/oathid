package flow

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/device"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// The method magic_link (issue #32, record 0032 items 33, 34, 59, 60 and 68).
//
// In browser mode, each email of the code step of the method has a sign-in link and
// the code. The code and the link are one credential: when the person uses one, the
// other stops. The link has the lifetime of the code.
//
//   - The link is {issuer}/v1/links/{token}. The token is the flow ID, a dot and a
//     random value of 256 bits. The flow ID finds the flow. The flow keeps only the
//     hash of the token (flowData.LinkHashes).
//   - GET /v1/links/{token} does not use the token, because mail security gateways
//     open each link of an email. It sends the browser to {ui_url}/link#token={token}.
//     The logs have the route pattern only, not the path with the token.
//   - POST /v1/links with the token only is a preview: the masked address, the
//     flow type, and client_id and return_to of the flow. The token stays valid.
//   - POST /v1/links with the token and confirm = true uses the token. The device
//     that sends it gets the session: the flow moves to that browser and continues
//     after the code step. The risk engine evaluates it as a code submit.
//   - An unknown, used or expired token, or a token of an expired flow, gives the
//     problem flow_expired. If OathID knows the flow of the token, the problem has
//     client_id and return_to of the flow.
//   - In native mode, the email has the code only: the browser that opens a link
//     does not have the PKCE verifier of the app.

// The texts of the method magic_link.
var (
	lblMagicLink = label{Key: "button.magic_link", Text: "Email me a sign-in link"}
	msgLinkSent  = message{Key: "info.link_sent", Text: "We sent a sign-in link and a code to {address}.", Type: "info"}
)

// maxLinkHashes is the number of link hashes that a flow keeps: the first code and
// the resends, with a margin.
const maxLinkHashes = 2 * (maxResends + 1)

// linkTokenPattern is the syntax of a link token: the flow ID, a dot and 32 random
// bytes in base64url.
var linkTokenPattern = regexp.MustCompile(`^(flw_[0-9A-Za-z]{1,60})\.[A-Za-z0-9_-]{43}$`)

// newLink makes the link token of a new code, keeps its hash and returns the link.
func (o *op) newLink() string {
	token := o.f.ID + "." + id.Secret(32)
	o.d.LinkHashes = append(o.d.LinkHashes, id.Hash(token))
	if n := len(o.d.LinkHashes); n > maxLinkHashes {
		o.d.LinkHashes = o.d.LinkHashes[n-maxLinkHashes:]
	}
	return strings.TrimRight(o.t.Issuer, "/") + "/v1/links/" + token
}

// codeMethod returns the method of the factor of a correct code: magic_link for the
// use of a sign-in link, else email_code. A registration that waits for the profile
// step after a sign-in link also gets magic_link (profileState.Link).
func (o *op) codeMethod() string {
	if o.linkUsed || (o.d.Profile.pending() && o.d.Profile.Link) {
		return methodMagicLink
	}
	return methodEmailCode
}

// handleOpenLink is GET /v1/links/{token}. It does not read the store and does not
// use the token. It sends the browser to the link page of the UI, with the token in
// the fragment: the browser does not send a fragment to a server.
func (e *Engine) handleOpenLink(w http.ResponseWriter, r *http.Request) {
	t := tenant.FromContext(r.Context())
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	token := chi.URLParam(r, "token")
	if !linkTokenPattern.MatchString(token) {
		// The link page shows that the link is not valid.
		token = ""
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, strings.TrimRight(t.UIURL, "/")+"/link#token="+url.QueryEscape(token), http.StatusSeeOther)
}

// linkRequest is the body of POST /v1/links.
type linkRequest struct {
	Token   string `json:"token"`
	Confirm bool   `json:"confirm"`
}

// handleLink is POST /v1/links: the preview of a token, or with confirm the use of
// the token.
func (e *Engine) handleLink(w http.ResponseWriter, r *http.Request) {
	t := tenant.FromContext(r.Context())
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	// Only the content type application/json: it makes the browser send a CORS
	// preflight, and CORS accepts only the origins of the tenant. A form of a
	// different site cannot send it.
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrUnsupportedMediaType, "use application/json"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFlowBody)
	var req linkRequest
	if err := httpx.DecodeJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if req.Token == "" {
		httpx.WriteProblem(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/token", Code: "required"}))
		return
	}
	if req.Confirm {
		e.confirmLink(w, r, t, req.Token)
		return
	}
	e.previewLink(w, r, t, req.Token)
}

// linkCheck is the result of the check of a link token.
type linkCheck struct {
	f *store.Flow
	d *flowData
	// known tells that the token is a token of the flow f: the token of the current
	// code, or a used, expired or replaced token.
	known bool
	// valid tells that the token is the token of the current code of an active
	// flow at the code step.
	valid bool
}

// findLink reads the flow of a link token and does a check of the token. If update
// is true, it locks the flow. A token without a flow, or with an incorrect random
// value, gives a check with known false.
func findLink(ctx context.Context, q *store.Q, t *store.Tenant, token string, now time.Time, update bool) (linkCheck, error) {
	m := linkTokenPattern.FindStringSubmatch(token)
	if m == nil {
		return linkCheck{}, nil
	}
	get := q.GetFlow
	if update {
		get = q.GetFlowForUpdate
	}
	f, err := get(ctx, t.ID, m[1])
	if errors.Is(err, store.ErrNotFound) {
		return linkCheck{}, nil
	}
	if err != nil {
		return linkCheck{}, err
	}
	d, err := decodeData(f)
	if err != nil {
		return linkCheck{}, err
	}
	h := id.Hash(token)
	c := linkCheck{f: f, d: d}
	for _, lh := range d.LinkHashes {
		if subtle.ConstantTimeCompare(lh, h) == 1 {
			c.known = true
		}
	}
	if !c.known {
		return linkCheck{}, nil
	}
	current := d.LinkHashes[len(d.LinkHashes)-1]
	c.valid = subtle.ConstantTimeCompare(current, h) == 1 &&
		f.Mode == modeBrowser && f.State == stateActive && now.Before(f.ExpiresAt) &&
		f.Step != nil && *f.Step == stepCode && d.LinkChosen && !d.NoCode && !d.EmailChange.pending() &&
		len(d.CodeHash) > 0 && d.CodeExpires != nil && !now.After(*d.CodeExpires)
	return c, nil
}

// gone returns the problem flow_expired of a token that is not valid. If OathID knows
// the flow of the token, the problem has client_id and return_to of the flow.
func (c linkCheck) gone() *httpx.Error {
	e := httpx.E(httpx.ErrFlowExpired, "")
	if c.known {
		e.Flow = &httpx.FlowRef{ClientID: c.f.ClientID, ReturnTo: c.f.ReturnTo}
	}
	return e
}

// linkPreview is the response of POST /v1/links without confirm. ClientID and
// ReturnTo are also in the problem flow_expired of a known token. With them, the link
// page can start a new sign-in after a reload (record 0032, item 77).
type linkPreview struct {
	Address  string  `json:"address"`
	FlowType string  `json:"flow_type"`
	ClientID string  `json:"client_id"`
	ReturnTo *string `json:"return_to"`
}

// linkResult is the response of POST /v1/links with confirm.
type linkResult struct {
	FlowID   string `json:"flow_id"`
	FlowType string `json:"flow_type"`
}

// previewLink gives the masked address, the flow type, the client and the return URL
// of the flow of a valid token. It does not use the token. The risk engine does not
// evaluate the preview, and an unknown token does not count as an incorrect code.
// Cause: the preview gives no access, and nobody can guess 256 random bits. The rate
// limit of the Flow API applies (record 0032, item 68).
func (e *Engine) previewLink(w http.ResponseWriter, r *http.Request, t *store.Tenant, token string) {
	c, err := findLink(r.Context(), e.d.Store.Q(), t, token, time.Now(), false)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if !c.valid {
		httpx.WriteProblem(w, r, c.gone())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, linkPreview{Address: identity.MaskEmailPreview(c.d.codeAddress()), FlowType: c.f.Type,
		ClientID: c.f.ClientID, ReturnTo: c.f.ReturnTo})
}

// confirmLink uses a valid token. The risk engine evaluates the request as a code
// submit. The flow moves to the browser of the request if the flow cookie of the
// request does not agree with the flow, and continues as after a correct code.
func (e *Engine) confirmLink(w http.ResponseWriter, r *http.Request, t *store.Tenant, token string) {
	ctx := r.Context()
	ip := httpx.ClientIP(r)
	ctx = audit.WithActor(ctx, audit.Actor{Type: audit.ActorAnonymous, IP: ip})
	r = r.WithContext(ctx)
	c, err := findLink(ctx, e.d.Store.Q(), t, token, time.Now(), false)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	in := risk.Input{Operation: risk.OpFlowSubmit, IP: ip, CodeSubmit: true}
	if c.known {
		in.Identifier, in.IdentityID, in.FlowID = c.d.codeAddress(), c.d.IdentityID, c.f.ID
	}
	if c.valid {
		// A valid device cookie of the identity gives the request the counters of the
		// device, as for a code submit.
		if in.DeviceID, err = e.knownDevice(r, t, c.f, c.d, nil); err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
	}
	dec, err := e.d.Risk.Evaluate(ctx, t, in)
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

	var o *op
	var secret string
	err = e.d.Store.Tx(ctx, func(q *store.Q) error {
		now := time.Now().UTC()
		c, err := findLink(ctx, q, t, token, now, true)
		if err != nil {
			return err
		}
		o = &op{e: e, r: r, ctx: ctx, q: q, t: t, f: c.f, d: c.d, now: now, ip: ip, status: http.StatusOK,
			device: in.DeviceID, linkUsed: true}
		// A block of the source can start after the evaluation, as for a code submit.
		if until, err := e.d.Risk.SourceBlocked(ctx, q, t, in); err != nil || until != nil {
			if until != nil {
				o.problem = o.rateLimited(until)
			}
			return err
		}
		if !c.valid {
			o.problem = c.gone()
			return e.linkNotValid(o, c, in)
		}
		// A registration that takes an identifier from a different identity does not
		// move to a different browser (proof.go). The link stays valid in the browser
		// of the flow.
		if checkBinding(r, t, c.f, false) != nil {
			if takes, err := o.linkTakes(); err != nil || takes {
				if takes {
					o.problem = c.gone()
				}
				return err
			}
		}
		// The code and the link are one credential: when the person uses the link,
		// the code stops.
		o.consumeCode()
		// The flow moves before it continues: dropBrowserState must remove the state
		// that must not move before the flow uses it.
		secret = browserSecretFrom(r, t)
		if checkBinding(r, t, c.f, false) != nil {
			o.moveTo(secret)
		}
		// If the identity is not active, or the address left the identity after the
		// email, codeAccepted gives the problem flow_expired. Then the flow gets the
		// state failed (codeRefused).
		if err := o.codeAccepted(); err != nil {
			return err
		}
		if o.problem == nil && o.status != http.StatusOK {
			// The flow stays at the code step. The reads of the flow show the
			// messages, for example a refused registration.
			o.d.LinkFeedback = o.fb.keep()
		}
		return o.save()
	})
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	for _, fn := range o.after {
		fn()
	}
	// The cookies come before a problem, as in a submit: the flow and the session
	// are in the store.
	if secret != "" {
		setFlowCookie(w, t, secret)
	}
	if o.token != "" && o.sess != nil {
		session.SetCookie(w, t, o.token, o.sess.ExpiresAt)
	}
	if o.deviceCookie != "" {
		device.SetCookie(w, t, o.deviceCookie, o.deviceExpires)
	}
	if o.problem != nil {
		httpx.WriteProblem(w, r, o.problem)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, linkResult{FlowID: o.f.ID, FlowType: o.f.Type})
}

// linkNotValid records a token that is not valid. An unknown token counts as an
// incorrect code of the source: nobody can know it, except by a guess. If that
// failure starts a block of the source, the problem is rate_limited, as for a code
// submit. A known flow after its end time gets the state expired.
func (e *Engine) linkNotValid(o *op, c linkCheck, in risk.Input) error {
	if !c.known {
		until, err := e.d.Risk.CodeFailure(o.ctx, o.q, o.t, risk.Input{Operation: in.Operation, IP: in.IP})
		if until != nil {
			o.problem = o.rateLimited(until)
		}
		return err
	}
	if c.f.State == stateActive && !o.now.Before(c.f.ExpiresAt) {
		c.f.State, c.f.Step = stateExpired, nil
		o.dirty = true
	}
	return o.save()
}

// save writes the flow of the operation if it changed.
func (o *op) save() error {
	if !o.dirty {
		return nil
	}
	data, err := json.Marshal(o.d)
	if err != nil {
		return err
	}
	o.f.Data = data
	return o.q.UpdateFlow(o.ctx, o.f)
}

// moveTo binds the flow to the browser of the request, with the browser secret of
// the flow cookie: a sign-in link that a different browser opened. The first browser
// then has no binding. The flow gets a new CSRF token, and loses the state that must
// not move (dropBrowserState).
func (o *op) moveTo(secret string) {
	o.f.BrowserHash = id.Hash(secret)
	csrf := id.Secret(24)
	o.f.CSRFToken = &csrf
	o.d.dropBrowserState()
	o.dirty = true
}

// dropBrowserState removes the state of a flow that must not move to a different
// browser (record 0032, item 30). The account linking keeps the result of an upstream
// sign-in in the flow (Linkable), and removes it here. Else an attacker can sign in
// through a provider account with the address of a victim. Then the attacker sends a
// sign-in link to the victim, and one click of the victim links the provider account
// of the attacker.
// The account of an upstream registration that waits for the profile step
// (UpstreamAccount) is also such state. A flow moves only at the code step, thus it
// does not have that state at a move. The removal is a guard: after it, the flow
// cannot complete that registration.
func (d *flowData) dropBrowserState() {
	d.Linkable = nil
	if d.UpstreamAccount == nil {
		return
	}
	d.UpstreamAccount = nil
	if d.Profile.pending() && d.Profile.Kind == pendingConnection {
		d.Profile = nil
	}
}

// setFlowCookie sets the flow cookie with the browser secret.
func setFlowCookie(w http.ResponseWriter, t *store.Tenant, secret string) {
	http.SetCookie(w, &http.Cookie{
		Name: tenant.CookieName(t, flowCookieBase), Value: secret, Path: "/",
		HttpOnly: true, Secure: tenant.Secure(t), SameSite: http.SameSiteLaxMode,
	})
}
