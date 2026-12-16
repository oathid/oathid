package flow

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/device"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// submitRequest is the body of a submit.
type submitRequest struct {
	Step   string                     `json:"step"`
	Values map[string]json.RawMessage `json:"values"`
}

// str returns the value as a string. ok is false if the value is not a JSON string.
func str(values map[string]json.RawMessage, key string) (string, bool) {
	raw, found := values[key]
	if !found {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// op is one submit in its transaction.
type op struct {
	e   *Engine
	r   *http.Request
	ctx context.Context
	q   *store.Q
	t   *store.Tenant
	f   *store.Flow
	d   *flowData
	now time.Time
	ip  string
	// method is the method of a submit at the identifier step: email_code, sms_code
	// or password.
	method string

	// The outputs.
	status  int
	fb      feedback
	problem *httpx.Error
	dirty   bool
	sess    *store.Session
	token   string
	after   []func()
	// signedOut tells that the response must remove the session cookie.
	signedOut bool

	// device is the known device of the submit (issue #142), or an empty string.
	// The risk engine then uses the counters of the device.
	device string
	// deviceCookie is the new value of the device cookie, and deviceExpires its end.
	deviceCookie  string
	deviceExpires time.Time

	// linkUsed tells that the operation is the use of a sign-in link (link.go), not
	// a submit.
	linkUsed bool

	// mig is the migrate_credential call of the submit, or nil (migrate.go).
	mig *migrateCall

	// created is the identity that this operation made, before the flow records
	// it (mayWriteCredential).
	created string
}

func (e *Engine) handleSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFlowBody)
	var req submitRequest
	if err := httpx.DecodeJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	f, err := e.load(r, t, true)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	recordStep(ctx, f.Type, req.Step)
	if req.Step == "" {
		httpx.WriteProblem(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/step", Code: "required"}))
		return
	}
	if req.Values == nil {
		httpx.WriteProblem(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/values", Code: "required"}))
		return
	}
	if err := precheck(f, req.Step, e.now()); err != nil {
		if errors.Is(err, errExpired) {
			if err := e.expire(ctx, t, f.ID); err != nil {
				httpx.WriteProblem(w, r, err)
				return
			}
			err = httpx.E(httpx.ErrFlowExpired, "")
		}
		httpx.WriteProblem(w, r, err)
		return
	}
	d, err := decodeData(f)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}

	// The risk engine evaluates the submit before the engine reads the values.
	ident := d.codeAddress()
	if raw, ok := str(req.Values, "identifier"); ok && *f.Step == stepIdentifier {
		if _, v, ok := d.normalizeIdentifier(raw); ok {
			ident = v
		}
	}
	// A change of the email address sends a code to the new address. Thus the
	// velocity rules count the submit for the new address, as a sign-in for it.
	if raw, ok := str(req.Values, "email"); ok && *f.Step == stepSettings {
		if v, err := identity.NormalizeEmail(raw); err == nil {
			ident = v
		}
	}
	ip := httpx.ClientIP(r)
	// The audit events of the submit get the address of the client.
	ctx = audit.WithActor(ctx, audit.Actor{Type: audit.ActorAnonymous, IP: ip})
	// A submit of a flow type with noRisk only decreases the risk, for example a
	// sign-out. The risk engine does not evaluate it, thus a block cannot stop it.
	var deviceID string
	dec := risk.Decision{Action: risk.Allow}
	if !flowKinds[f.Type].noRisk {
		// The code_guessing rule applies to the code submits and to the resends of a code.
		// The password rules apply to the password submits.
		_, hasCode := req.Values["code"]
		_, hasPassword := req.Values["password"]
		action, _ := str(req.Values, "action")
		in := risk.Input{
			Operation: risk.OpFlowSubmit, IP: ip, Identifier: ident, IdentityID: d.IdentityID, FlowID: f.ID,
			CodeResend: *f.Step == stepCode && action == "resend",
			CodeSubmit: *f.Step == stepCode && hasCode && (action == "" || action == "submit"),
			// A submit that sends a code to a new address of the identity: the change of
			// the email address, and its resend.
			NewAddressCode: (*f.Step == stepSettings && action == "change_email") ||
				(*f.Step == stepCode && action == "resend" && d.EmailChange.pending()),
			PasswordSubmit: *f.Step == stepPassword && hasPassword && (action == "" || action == "submit"),
		}
		if *f.Step == stepCode && d.EmailChange.pending() {
			// The incorrect codes of a change of the email address count for the identity.
			in.CodeKey = d.IdentityID
		}
		if *f.Step == stepCode && !d.EmailChange.pending() && d.phone() {
			// The guesses of an SMS code count as the guesses of an email code, with
			// their own cause code.
			in.CodeCause = risk.CauseSMSCodeGuessing
		}
		if recoveryCodeGuess(f, d, req.Values) {
			in.CodeSubmit, in.CodeCause = true, risk.CauseRecoveryGuessing
		}
		// A valid device cookie of the identity of the code address gives the submit the
		// counters of the device (issue #142).
		deviceID, err = e.knownDevice(r, t, f, d, req.Values)
		if err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
		in.DeviceID = deviceID
		dec, err = e.d.Risk.Evaluate(ctx, t, in)
		if err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
	}
	switch dec.Action {
	case risk.Block:
		var until *time.Time
		if !dec.Until.IsZero() {
			until = &dec.Until
		}
		httpx.WriteProblem(w, r, rateLimitedUntil(until, e.now()))
		return
	case risk.Delay:
		if dec.Delay > 0 && !e.wait(ctx, dec.Delay) {
			return
		}
	}
	// The migrate_credential hook runs before the transaction of the submit
	// (migrate.go).
	mig, err := e.migrateBefore(ctx, r, t, f, d, req.Values, ip, deviceID)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}

	var o *op
	err = e.d.Store.Tx(ctx, func(q *store.Q) error {
		f, err := q.GetFlowForUpdate(ctx, t.ID, f.ID)
		if err != nil {
			return err
		}
		if err := checkBinding(r, t, f, true); err != nil {
			return err
		}
		if err := precheck(f, req.Step, e.now()); err != nil {
			if errors.Is(err, errExpired) {
				return httpx.E(httpx.ErrFlowExpired, "")
			}
			return err
		}
		d, err := decodeData(f)
		if err != nil {
			return err
		}
		o = &op{e: e, r: r, ctx: ctx, q: q, t: t, f: f, d: d, now: e.now().UTC(), ip: ip, status: http.StatusOK, device: deviceID, mig: mig}
		if err := o.run(req.Values); err != nil {
			return err
		}
		if !o.dirty {
			return nil
		}
		data, err := json.Marshal(o.d)
		if err != nil {
			return err
		}
		o.f.Data = data
		return q.UpdateFlow(ctx, o.f)
	})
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
	if o.signedOut {
		session.ClearCookie(w, t)
	}
	if o.deviceCookie != "" {
		device.SetCookie(w, t, o.deviceCookie, o.deviceExpires)
	}
	if o.problem != nil {
		httpx.WriteProblem(w, r, o.problem)
		return
	}
	if err := e.view(ctx, t, o.f, o.d); err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	httpx.WriteJSON(w, o.status, render(o.f, o.d, &o.fb))
}

// errExpired tells that the flow expired.
var errExpired = errors.New("flow: expired")

// precheck does a check of the state, the expiry and the step of the flow.
func precheck(f *store.Flow, stepName string, now time.Time) error {
	if now.After(f.ExpiresAt) {
		return errExpired
	}
	if f.State != stateActive || f.Step == nil {
		return httpx.E(httpx.ErrFlowNotActive, "")
	}
	if stepName != *f.Step {
		return httpx.E(httpx.ErrStepMismatch, "the current step is %s", *f.Step)
	}
	return nil
}

func invalidValue(name string) error {
	return httpx.Invalid(httpx.FieldError{Pointer: "/values/" + name, Code: "invalid"})
}

// run processes the values of the current step with the handler of the step.
func (o *op) run(values map[string]json.RawMessage) error {
	def, ok := lookupStep(o.f.Type, *o.f.Step)
	if !ok {
		return httpx.E(httpx.ErrFlowNotActive, "")
	}
	// The messages of a sign-in link stay until the next submit.
	if o.d.LinkFeedback != nil {
		o.d.LinkFeedback = nil
		o.dirty = true
	}
	// The messages of an upstream sign-in apply until the next submit.
	if len(o.d.Notice) > 0 {
		o.d.Notice, o.dirty = nil, true
	}
	return def.handle(o, values)
}

// rateLimited returns the rate_limited problem for a block that ends at until.
func (o *op) rateLimited(until *time.Time) *httpx.Error { return rateLimitedUntil(until, o.now) }

// rateLimitedUntil returns the rate_limited problem. Retry-After is the time to the
// end of the block, or blockRetryAfter if the block has no end time.
func rateLimitedUntil(until *time.Time, now time.Time) *httpx.Error {
	retry := blockRetryAfter
	if until != nil {
		if s := int(math.Ceil(until.Sub(now).Seconds())); s > 0 {
			retry = s
		}
	}
	return &httpx.Error{Code: httpx.ErrRateLimited, RetryAfter: retry}
}

func (o *op) riskInput() risk.Input {
	return risk.Input{
		Operation: risk.OpFlowSubmit, IP: o.ip, Identifier: o.d.Identifier, IdentityID: o.d.IdentityID, FlowID: o.f.ID,
		DeviceID: o.device,
	}
}

// codeRiskInput is the risk input of a code check and of a resend at the code step.
// An SMS code has the cause code sms_code_guessing.
func (o *op) codeRiskInput() risk.Input {
	in := o.riskInput()
	if o.d.phone() && !o.d.EmailChange.pending() {
		in.CodeCause = risk.CauseSMSCodeGuessing
	}
	return in
}

// knownDevice returns the known device of a submit (issue #142): the device of a
// valid device cookie of the identity of the code address. At the identifier step,
// that is the identity of the submitted identifier. Only a browser flow can have a
// known device. A code to a new address (the change of the email address) never
// uses a device. knownDevice returns an empty string if the submit uses the shared
// counters.
func (e *Engine) knownDevice(r *http.Request, t *store.Tenant, f *store.Flow, d *flowData, values map[string]json.RawMessage) (string, error) {
	if f.Mode != modeBrowser || f.Step == nil || *f.Step == stepSettings || d.EmailChange.pending() || device.Cookie(r, t) == "" {
		return "", nil
	}
	ctx := r.Context()
	q := e.d.Store.Q()
	identityID := d.IdentityID
	if *f.Step == stepIdentifier {
		raw, _ := str(values, "identifier")
		typ, value, ok := d.normalizeIdentifier(raw)
		if !ok {
			return "", nil
		}
		identityID = ""
		idf, err := q.FindSignInIdentifier(ctx, t.ID, typ, value)
		switch {
		case err == nil:
			identityID = idf.IdentityID
		case !errors.Is(err, store.ErrNotFound):
			return "", err
		}
	}
	dev, err := device.ForIdentity(ctx, q, r, t, identityID, e.now().UTC())
	if err != nil || dev == nil {
		return "", err
	}
	return dev.ID, nil
}
