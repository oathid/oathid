package flow

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// The limits of the code step.
const (
	maxCodeAttempts = 5
	maxResends      = 3
	resendInterval  = 30 * time.Second
	blockRetryAfter = 60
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

	// The outputs.
	status  int
	fb      feedback
	problem *httpx.Error
	dirty   bool
	sess    *store.Session
	token   string
	after   []func()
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
	if err := precheck(f, req.Step, time.Now()); err != nil {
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
	ident := d.Identifier
	if raw, ok := str(req.Values, "identifier"); ok && *f.Step == stepIdentifier {
		if v, err := identity.NormalizeEmail(raw); err == nil {
			ident = v
		}
	}
	ip := httpx.ClientIP(r)
	// The audit events of the submit get the address of the client.
	ctx = audit.WithActor(ctx, audit.Actor{Type: audit.ActorAnonymous, IP: ip})
	dec, err := e.d.Risk.Evaluate(ctx, t, risk.Input{
		Operation: risk.OpFlowSubmit, IP: ip, Identifier: ident, IdentityID: d.IdentityID, FlowID: f.ID,
	})
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	switch dec.Action {
	case risk.Block:
		httpx.WriteProblem(w, r, &httpx.Error{Code: httpx.ErrRateLimited, RetryAfter: blockRetryAfter})
		return
	case risk.Delay:
		if dec.Delay > 0 {
			timer := time.NewTimer(dec.Delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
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
		if err := precheck(f, req.Step, time.Now()); err != nil {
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
	if o.problem != nil {
		httpx.WriteProblem(w, r, o.problem)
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

// run processes the values of the current step.
func (o *op) run(values map[string]json.RawMessage) error {
	switch *o.f.Step {
	case stepIdentifier:
		if raw, ok := values["passkey"]; ok {
			if o.f.Type != typeSignIn || !o.d.has(methodPasskey) {
				return invalidValue("passkey")
			}
			return o.passkeyLogin(raw)
		}
		if m, found := values["method"]; found {
			var method string
			if err := json.Unmarshal(m, &method); err != nil || method != methodEmailCode {
				return invalidValue("method")
			}
		}
		if !o.d.has(methodEmailCode) {
			return invalidValue("method")
		}
		raw, ok := str(values, "identifier")
		if !ok {
			raw = ""
		}
		name := ""
		if o.f.Type == typeRegistration {
			if _, found := values["name"]; found {
				v, ok := str(values, "name")
				if !ok {
					return invalidValue("name")
				}
				name = strings.TrimSpace(v)
			}
		}
		return o.identifier(raw, name)
	case stepCode:
		if action, found := values["action"]; found {
			var a string
			if err := json.Unmarshal(action, &a); err != nil || (a != "resend" && a != "submit") {
				return invalidValue("action")
			}
			if a == "resend" {
				return o.resend()
			}
		}
		code, ok := str(values, "code")
		if !ok {
			return invalidValue("code")
		}
		return o.code(code)
	case stepPasskeyEnroll:
		if action, found := values["action"]; found {
			var a string
			if err := json.Unmarshal(action, &a); err != nil || a != "skip" {
				return invalidValue("action")
			}
			return o.complete()
		}
		raw, ok := values["passkey"]
		if !ok {
			return invalidValue("passkey")
		}
		return o.enroll(raw)
	}
	return httpx.E(httpx.ErrFlowNotActive, "")
}

// rateLimited returns the problem for a locked identity.
func (o *op) rateLimited(until *time.Time) *httpx.Error {
	retry := blockRetryAfter
	if until != nil {
		if s := int(math.Ceil(until.Sub(o.now).Seconds())); s > 0 {
			retry = s
		}
	}
	return &httpx.Error{Code: httpx.ErrRateLimited, RetryAfter: retry}
}

// codeLocked is the problem for an identifier with a lock after code guesses. The
// lock applies only to email codes: a passkey sign-in stays possible, and the problem
// code tells the UI to offer it.
func (o *op) codeLocked(until *time.Time) *httpx.Error {
	e := o.rateLimited(until)
	e.Code = httpx.ErrEmailCodeLocked
	return e
}

func (o *op) riskInput() risk.Input {
	return risk.Input{Operation: risk.OpFlowSubmit, IP: o.ip, Identifier: o.d.Identifier, IdentityID: o.d.IdentityID, FlowID: o.f.ID}
}

// identifier processes the identifier step with an email code. The response is the
// same for a known and an unknown identifier.
func (o *op) identifier(raw, name string) error {
	email, err := identity.NormalizeEmail(raw)
	if err != nil {
		o.status = http.StatusBadRequest
		o.fb.node("identifier", msgIdentifierInvalid)
		return nil
	}
	if utf8.RuneCountInString(name) > 200 {
		o.status = http.StatusBadRequest
		o.fb.node("name", msgNameInvalid)
		return nil
	}
	var ident *store.Identity
	idf, err := o.q.FindIdentifier(o.ctx, o.t.ID, "email", email)
	switch {
	case err == nil:
		ident, err = o.q.GetIdentity(o.ctx, o.t.ID, idf.IdentityID)
		if errors.Is(err, store.ErrNotFound) {
			ident = nil
		} else if err != nil {
			return err
		}
	case errors.Is(err, store.ErrNotFound):
	default:
		return err
	}
	// A lock after code guesses applies to the identifier, for a known and an unknown
	// identifier alike. Thus the response does not tell which accounts exist.
	until, err := o.e.d.Risk.IdentifierLocked(o.ctx, o.q, o.t, email)
	if err != nil {
		return err
	}
	if ident != nil && ident.Locked(o.now) && (until == nil || ident.LockedUntil.After(*until)) {
		until = ident.LockedUntil
	}
	if until != nil {
		in := o.riskInput()
		in.Identifier = email
		if ident != nil {
			in.IdentityID = ident.ID
		}
		if err := o.e.d.Risk.Locked(o.ctx, o.q, o.t, in); err != nil {
			return err
		}
		o.problem = o.codeLocked(until)
		return nil
	}
	o.d.Identifier = email
	send := false
	switch {
	case ident != nil && ident.State == "active":
		o.d.IdentityID = ident.ID
		send = true
	case ident != nil:
		o.d.NoCode = true
	case o.f.Type != typeVerification && (o.d.Def.RegistrationEnabled || o.f.Type == typeRegistration):
		o.d.Registration = true
		o.d.Name = name
		send = true
	default:
		o.d.NoCode = true
	}
	o.d.PasskeyGet, o.d.PasskeyGetOptions = nil, nil
	if err := o.issueCode(send); err != nil {
		return err
	}
	next := stepCode
	o.f.Step = &next
	o.dirty = true
	return nil
}

// sixDigits returns a random 6-digit code.
func sixDigits() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// issueCode makes a new code and keeps its hash. If send is true, it writes the
// email to the outbox, in the locale of the flow.
func (o *op) issueCode(send bool) error {
	code, err := sixDigits()
	if err != nil {
		return err
	}
	ttl := o.t.Settings.CodeTTL()
	exp := o.now.Add(ttl)
	sent := o.now
	o.d.CodeHash = id.Hash(o.f.ID + ":" + code)
	o.d.CodeExpires, o.d.CodeSentAt = &exp, &sent
	if !send {
		return nil
	}
	from := o.t.Settings.EmailFrom
	if from == "" {
		from = "OathID <no-reply@localhost>"
	}
	msg, err := i18n.Render(i18n.ChannelEmail, i18n.KindCode, o.d.Locale, i18n.CodeData{
		Code: code, Minutes: int(math.Ceil(ttl.Minutes())),
	})
	if err != nil {
		return err
	}
	return events.SendEmail(o.ctx, o.q, o.t.ID, events.Email{
		From: from, To: o.d.Identifier, Subject: msg.Subject, Text: msg.Text, Code: code,
	})
}

// resend makes a new code, at most maxResends times and after resendInterval.
func (o *op) resend() error {
	if o.d.Resends >= maxResends || (o.d.CodeSentAt != nil && o.now.Sub(*o.d.CodeSentAt) < resendInterval) {
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgResendLimit)
		return nil
	}
	o.d.Resends++
	o.dirty = true
	return o.issueCode(!o.d.NoCode)
}

// validCode tells if v has the syntax of a code.
func validCode(v string) bool {
	if len(v) != 6 {
		return false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// code processes the code step.
func (o *op) code(v string) error {
	if o.d.CodeExpires == nil || o.now.After(*o.d.CodeExpires) {
		o.status = http.StatusBadRequest
		o.fb.node("code", msgCodeExpired)
		return nil
	}
	until, err := o.e.d.Risk.IdentifierLocked(o.ctx, o.q, o.t, o.d.Identifier)
	if err != nil {
		return err
	}
	if o.d.IdentityID != "" {
		ident, err := o.q.GetIdentity(o.ctx, o.t.ID, o.d.IdentityID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if ident != nil && ident.Locked(o.now) && (until == nil || ident.LockedUntil.After(*until)) {
			until = ident.LockedUntil
		}
	}
	if until != nil {
		if err := o.e.d.Risk.Locked(o.ctx, o.q, o.t, o.riskInput()); err != nil {
			return err
		}
		o.problem = o.codeLocked(until)
		return nil
	}
	ok := !o.d.NoCode && len(o.d.CodeHash) > 0 && validCode(v) &&
		subtle.ConstantTimeCompare(id.Hash(o.f.ID+":"+v), o.d.CodeHash) == 1
	if !ok {
		o.d.Attempts++
		o.dirty = true
		// The code failures count for each identifier, known or unknown.
		until, err := o.e.d.Risk.CodeFailure(o.ctx, o.q, o.t, o.riskInput())
		if err != nil {
			return err
		}
		if until != nil {
			o.problem = o.codeLocked(until)
			return nil
		}
		o.status = http.StatusBadRequest
		if o.d.Attempts >= maxCodeAttempts {
			return failFlow(o.ctx, o.q, o.t, o.f, o.d, "too_many_attempts")
		}
		o.fb.node("code", msgCodeInvalid)
		return nil
	}

	// The code is correct.
	switch {
	case o.d.IdentityID != "":
		ident, err := o.q.GetIdentity(o.ctx, o.t.ID, o.d.IdentityID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && ident.State != "active") {
			o.status = http.StatusBadRequest
			o.fb.node("code", msgCodeInvalid)
			return nil
		}
		if err != nil {
			return err
		}
		if err := o.q.SetIdentifierVerified(o.ctx, o.t.ID, "email", o.d.Identifier, o.now); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		o.consumeCode()
		o.d.Methods = []string{methodEmailCode}
		if o.f.Type == typeVerification {
			return o.complete()
		}
		if err := o.authenticate(ident.ID, []string{"otp"}, session.AAL1); err != nil {
			return err
		}
		return o.complete()
	case o.d.Registration:
		return o.register()
	default:
		o.status = http.StatusBadRequest
		o.fb.node("code", msgCodeInvalid)
		return nil
	}
}

func (o *op) consumeCode() {
	o.d.CodeHash, o.d.CodeExpires = nil, nil
	o.dirty = true
}

// register makes the identity of a registration after a correct code.
func (o *op) register() error {
	// A different flow can take the identifier after the identifier step.
	if _, err := o.q.FindIdentifier(o.ctx, o.t.ID, "email", o.d.Identifier); err == nil {
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgRegistrationFailed)
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	traits := map[string]any{"email": o.d.Identifier}
	if o.d.Name != "" {
		traits["name"] = o.d.Name
	}
	raw, err := json.Marshal(traits)
	if err != nil {
		return err
	}
	schemaID := o.d.Def.SchemaID
	if schemaID == "" {
		schemaID = store.DefaultSchemaID
	}
	hctx := hooks.Context{
		FlowID: o.f.ID, FlowType: o.f.Type, ClientID: o.f.ClientID, IPAddress: o.ip, UserAgent: o.r.UserAgent(),
	}
	if o.e.d.Hooks != nil {
		changed, err := o.e.d.Hooks.BeforeRegistration(o.ctx, o.t, schemaID, raw, hctx)
		var denied *hooks.ErrDenied
		if errors.As(err, &denied) {
			o.status = http.StatusBadRequest
			text := denied.Message.Text
			if text == "" {
				text = "The registration is not permitted."
			}
			o.fb.step = append(o.fb.step, message{Key: denied.Message.Key, Text: text, Type: "error"})
			return nil
		}
		if err != nil {
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgRegistrationFailed)
			return nil
		}
		if changed != nil {
			// The hook cannot change the verified email address.
			var got map[string]any
			if json.Unmarshal(changed, &got) != nil {
				o.status = http.StatusBadRequest
				o.fb.step = append(o.fb.step, msgRegistrationFailed)
				return nil
			}
			email, _ := got["email"].(string)
			if norm, err := identity.NormalizeEmail(email); err != nil || norm != o.d.Identifier {
				slog.WarnContext(o.ctx, "before_registration hook changed the email address", "tenant", o.t.ID)
				o.status = http.StatusBadRequest
				o.fb.step = append(o.fb.step, msgRegistrationFailed)
				return nil
			}
			raw = changed
		}
	}
	ident, err := identity.Create(o.ctx, o.q, o.t.ID, identity.CreateParams{SchemaID: schemaID, Traits: raw, Verified: true})
	if err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgRegistrationFailed)
			return nil
		}
		return err
	}
	o.consumeCode()
	o.d.IdentityID, o.d.Registered, o.d.Registration = ident.ID, true, false
	o.d.Methods = []string{methodEmailCode}
	if o.e.d.Hooks != nil {
		traits := ident.Traits
		o.after = append(o.after, func() { o.e.d.Hooks.AfterRegistration(o.t, ident.ID, traits, hctx) })
	}
	if err := o.authenticate(ident.ID, []string{"otp"}, session.AAL1); err != nil {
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

// authenticate makes the session of the flow.
func (o *op) authenticate(identityID string, amr []string, acr string) error {
	s, token, err := o.e.d.Sessions.Create(o.ctx, o.q, o.t, session.CreateParams{
		IdentityID: identityID, AMR: amr, ACR: acr, ClientID: o.f.ClientID, IP: o.ip, UserAgent: o.r.UserAgent(),
	})
	if err != nil {
		return err
	}
	o.d.SessionID = s.ID
	o.sess = s
	if o.f.Mode == modeBrowser {
		o.token = token
	}
	o.dirty = true
	return nil
}

// complete sets the result of the flow and writes the audit event and the
// oathid.flow.completed event.
func (o *op) complete() error {
	f, d := o.f, o.d
	var result any
	switch {
	case f.Type == typeVerification:
		result = map[string]any{"type": "redirect", "redirect_to": f.ReturnTo}
	case f.Mode == modeNative:
		if o.e.codes == nil {
			return errors.New("flow: no code issuer")
		}
		if d.Native == nil {
			return errors.New("flow: native flow without OAuth values")
		}
		s := o.sess
		if s == nil {
			var err error
			if s, err = o.q.GetSession(o.ctx, o.t.ID, d.SessionID); err != nil {
				return err
			}
		}
		c, err := o.q.GetClient(o.ctx, o.t.ID, f.ClientID)
		if err != nil {
			return err
		}
		code, err := o.e.codes.IssueNativeCode(o.ctx, o.q, o.t, c, s, *d.Native)
		if err != nil {
			return err
		}
		result = map[string]any{"type": "authorization_code", "code": code, "state": nilIfEmpty(d.Native.State)}
	case d.Authorize:
		result = map[string]any{"type": "redirect", "redirect_to": f.ReturnTo}
	default:
		result = map[string]any{"type": "session", "session_id": d.SessionID, "redirect_to": f.ReturnTo}
	}
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	f.Result = b
	f.State, f.Step = stateCompleted, nil
	d.CodeHash, d.PasskeyGet, d.PasskeyCreate = nil, nil, nil
	o.dirty = true
	if err := audit.Write(o.ctx, o.q, o.t.ID, audit.Entry{
		Action: "flow.completed", TargetType: "flow", TargetID: f.ID,
		Details: map[string]any{
			"flow_type": f.Type, "mode": f.Mode, "identity_id": nilIfEmpty(d.IdentityID),
			"registered": d.Registered, "methods": flowEventData(f, d, "")["methods"],
		},
	}); err != nil {
		return err
	}
	return events.Emit(o.ctx, o.q, o.t.ID, events.FlowCompleted, d.IdentityID, flowEventData(f, d, ""))
}

// passkeyFailed sets the passkey_invalid message and makes new sign-in options.
func (o *op) passkeyFailed(reason error) error {
	slog.InfoContext(o.ctx, "passkey sign-in failed", "tenant", o.t.ID, "flow", o.f.ID, "err", reason)
	o.status = http.StatusBadRequest
	o.fb.node("passkey", msgPasskeyInvalid)
	if err := o.e.beginLogin(o.t, o.d); err == nil {
		o.dirty = true
	}
	return nil
}

// passkeyLogin processes a discoverable passkey sign-in at the identifier step.
func (o *op) passkeyLogin(raw json.RawMessage) error {
	if o.d.PasskeyGet == nil {
		return o.passkeyFailed(errors.New("no passkey session"))
	}
	wa, err := o.e.webAuthn(o.t)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return o.passkeyFailed(err)
	}
	var cred *store.Credential
	var ident *store.Identity
	var lookupErr error
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		c, err := o.q.GetCredentialByWebAuthnID(o.ctx, o.t.ID, rawID)
		if err != nil {
			lookupErr = err
			return nil, errors.New("unknown credential")
		}
		if c.Type != methodPasskey || subtle.ConstantTimeCompare([]byte(c.IdentityID), userHandle) != 1 {
			return nil, errors.New("the credential does not belong to the user handle")
		}
		i, err := o.q.GetIdentity(o.ctx, o.t.ID, c.IdentityID)
		if err != nil {
			lookupErr = err
			return nil, errors.New("unknown identity")
		}
		// A lock after code guesses applies only to email codes, thus a person with
		// a passkey is never locked out.
		if i.State != "active" {
			return nil, errors.New("the identity cannot sign in")
		}
		var wc webauthn.Credential
		if err := json.Unmarshal(c.Data, &wc); err != nil {
			return nil, errors.New("the credential data is not valid")
		}
		cred, ident = c, i
		return &waUser{id: []byte(i.ID), name: emailOf(i), creds: []webauthn.Credential{wc}}, nil
	}
	wc, err := wa.ValidateDiscoverableLogin(handler, *o.d.PasskeyGet, parsed)
	if lookupErr != nil && !errors.Is(lookupErr, store.ErrNotFound) {
		return lookupErr
	}
	if err != nil {
		return o.passkeyFailed(err)
	}
	if cred == nil || ident == nil {
		return o.passkeyFailed(errors.New("no credential"))
	}
	if wc.Authenticator.CloneWarning {
		return o.passkeyFailed(errors.New("the sign counter of the passkey went back"))
	}
	data, err := json.Marshal(wc)
	if err != nil {
		return err
	}
	if err := o.q.UpdateCredentialUse(o.ctx, o.t.ID, cred.ID, data, o.now); err != nil {
		return err
	}
	acr := session.AAL1
	if wc.Flags.UserVerified {
		acr = session.AAL2
	}
	o.d.IdentityID = ident.ID
	o.d.Identifier = emailOf(ident)
	o.d.Methods = []string{methodPasskey}
	o.d.PasskeyGet, o.d.PasskeyGetOptions = nil, nil
	if err := o.authenticate(ident.ID, []string{"hwk", "user"}, acr); err != nil {
		return err
	}
	return o.complete()
}

// enroll processes a passkey registration at the passkey_enroll step.
func (o *op) enroll(raw json.RawMessage) error {
	fail := func(reason error) error {
		slog.InfoContext(o.ctx, "passkey registration failed", "tenant", o.t.ID, "flow", o.f.ID, "err", reason)
		o.status = http.StatusBadRequest
		o.fb.node("passkey", msgPasskeyInvalid)
		if err := o.e.beginRegistration(o.t, o.d, nil); err == nil {
			o.dirty = true
		}
		return nil
	}
	if o.d.PasskeyCreate == nil || o.d.IdentityID == "" {
		return fail(errors.New("no passkey session"))
	}
	wa, err := o.e.webAuthn(o.t)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return fail(err)
	}
	user := &waUser{id: []byte(o.d.IdentityID), name: o.d.Identifier}
	wc, err := wa.CreateCredential(user, *o.d.PasskeyCreate, parsed)
	if err != nil {
		return fail(err)
	}
	if _, err := o.q.GetCredentialByWebAuthnID(o.ctx, o.t.ID, wc.ID); err == nil {
		return fail(errors.New("the passkey is already registered"))
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	data, err := json.Marshal(wc)
	if err != nil {
		return err
	}
	c := &store.Credential{
		TenantID: o.t.ID, ID: id.New(id.Credential), IdentityID: o.d.IdentityID, Type: methodPasskey,
		WebAuthnID: wc.ID, Data: data,
	}
	if err := o.q.CreateCredential(o.ctx, c); err != nil {
		return err
	}
	actor := audit.Actor{Type: audit.ActorIdentity, ID: o.d.IdentityID, IP: o.ip}
	if err := audit.Write(o.ctx, o.q, o.t.ID, audit.Entry{
		Action: "credential.added", TargetType: "credential", TargetID: c.ID, Actor: actor,
		Details: map[string]any{"identity_id": o.d.IdentityID, "credential_type": methodPasskey},
	}); err != nil {
		return err
	}
	if err := events.Emit(o.ctx, o.q, o.t.ID, events.CredentialAdded, o.d.IdentityID, map[string]any{
		"identity_id": o.d.IdentityID, "credential_id": c.ID, "credential_type": methodPasskey,
		"actor": map[string]any{"type": audit.ActorIdentity, "id": o.d.IdentityID},
	}); err != nil {
		return err
	}
	return o.complete()
}

// emailOf returns the email identifier of the identity, or an empty string.
func emailOf(i *store.Identity) string {
	for _, idf := range i.Identifiers {
		if idf.Type == "email" {
			return idf.Value
		}
	}
	return ""
}
