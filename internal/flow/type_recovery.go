package flow

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/store"
)

// typeRecovery is the recovery flow (issue #17): a person who lost access gets
// access back to the account. The identifier step offers an email code to a
// verified address and a recovery code. After the email code, the second_factor
// step follows if the identity has a second factor. A recovery code alone is
// sufficient, because it is the backup of the second factor. Then the flow makes the
// session and sends a notice to the verified address. If the sign_in flow has the
// password method, it shows the password_create step (the password reset). Last, it offers
// a new passkey.
const typeRecovery = "recovery"

func init() {
	registerFlowKind(typeRecovery, flowKind{
		satisfied:     recoverySatisfied,
		authenticated: recoveryAuthenticated,
		codeEmail:     i18n.KindRecoveryCode,
		verifiedOnly:  true,
		steps: map[string]stepDef{
			stepIdentifier:    {handle: handleRecoveryIdentifier, build: buildRecoveryIdentifier},
			stepRecoveryCode:  {handle: handleRecoveryCodeStep, build: buildRecoveryCode},
			stepPasskeyEnroll: {handle: handlePasskeyEnroll, build: buildRecoveryPasskeyEnroll},
		},
	})
}

// msgRecoveryPasskeyOffer is the text of the passkey_enroll step after a recovery.
var msgRecoveryPasskeyOffer = message{
	Key: "info.recovery_passkey_offer", Text: "Your account is recovered. Add a passkey to sign in next time.", Type: "info",
}

// buildRecoveryIdentifier adds the nodes of the identifier step of the recovery
// flow: the email address and one button for each method of the definition.
func buildRecoveryIdentifier(f *store.Flow, d *flowData, s *step) {
	s.Nodes = append(s.Nodes, inputNode("identifier", "email", true,
		label{Key: "field.identifier", Text: "Email address"}, map[string]string{"autocomplete": "email"}))
	if d.has(methodEmailCode) {
		s.Nodes = append(s.Nodes, buttonNode("method", methodEmailCode, lblEmailCode))
	}
	if d.has(methodRecoveryCode) {
		s.Nodes = append(s.Nodes, buttonNode("method", methodRecoveryCode, lblUseRecoveryCode))
	}
}

// handleRecoveryIdentifier processes a submit at the identifier step of the
// recovery flow. Without a method, the method is the first method of the step.
func handleRecoveryIdentifier(o *op, values map[string]json.RawMessage) error {
	method := methodEmailCode
	if !o.d.has(methodEmailCode) {
		method = methodRecoveryCode
	}
	if _, found := values["method"]; found {
		m, ok := str(values, "method")
		if !ok {
			return invalidValue("method")
		}
		method = m
	}
	if (method != methodEmailCode && method != methodRecoveryCode) || !o.d.has(method) {
		return invalidValue("method")
	}
	raw, _ := str(values, "identifier")
	o.method = method
	if method == methodEmailCode {
		// The identifier step of the sign-in sends the code. The flow type lets it
		// send the code only to a verified address of an active identity.
		return o.identifier(raw, "")
	}
	return o.recoveryIdentifier(raw)
}

// recoveryIdentifier processes the identifier step with the recovery_code method.
// The response is the same for a known and an unknown identifier: the
// recovery_code step follows, and each code for an unknown identifier is
// incorrect.
func (o *op) recoveryIdentifier(raw string) error {
	email, err := identity.NormalizeEmail(raw)
	if err != nil {
		o.status = http.StatusBadRequest
		o.fb.node("identifier", msgIdentifierInvalid)
		return nil
	}
	identityID := ""
	idf, err := o.q.FindSignInIdentifier(o.ctx, o.t.ID, "email", email)
	switch {
	case err == nil:
		ident, err := o.q.GetIdentity(o.ctx, o.t.ID, idf.IdentityID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err == nil && ident.State == "active" {
			identityID = ident.ID
		}
	case !errors.Is(err, store.ErrNotFound):
		return err
	}
	o.d.Identifier, o.d.IdentityID = email, identityID
	next := stepRecoveryCode
	o.f.Step = &next
	o.dirty = true
	return nil
}

// handleRecoveryCodeStep processes the recovery_code step of the recovery flow.
// After a first factor (an email code), the step is a second factor, as in the
// sign-in. Before a first factor, the back action returns to the identifier step.
func handleRecoveryCodeStep(o *op, values map[string]json.RawMessage) error {
	if o.d.Auth.authenticatedAs(o.d.IdentityID) {
		return handleRecoveryCode(o, values)
	}
	if raw, found := values["action"]; found {
		var a string
		if err := json.Unmarshal(raw, &a); err != nil || (a != "submit" && a != "back") {
			return invalidValue("action")
		}
		if a == "back" {
			o.d.Identifier, o.d.IdentityID = "", ""
			next := stepIdentifier
			o.f.Step = &next
			o.dirty = true
			return nil
		}
	}
	code, ok := str(values, "recovery_code")
	if !ok {
		return invalidValue("recovery_code")
	}
	return o.recoveryCodeFirst(code)
}

// recoveryCodeGuess tells if a submit sends a recovery code before a first factor of
// the recovery flow. The risk engine applies the code_guessing rule to it, with the
// cause code recovery_code_guessing.
func recoveryCodeGuess(f *store.Flow, d *flowData, values map[string]json.RawMessage) bool {
	if f.Type != typeRecovery || f.Step == nil || *f.Step != stepRecoveryCode || d.Auth.authenticatedAs(d.IdentityID) {
		return false
	}
	if _, found := values["recovery_code"]; !found {
		return false
	}
	a, _ := str(values, "action")
	return a == "" || a == "submit"
}

// recoveryCodeFirst does a check of a recovery code as the first factor. The rule
// of the email codes applies (record 0027): the incorrect codes count for the
// source and give a delay for the identifier, known or unknown. They do not block
// the identifier, because then each person who knows the address could block its
// owner. A recovery code has 80 bits, thus the block of the source and the delay
// are sufficient.
func (o *op) recoveryCodeFirst(code string) error {
	in := o.riskInput()
	in.CodeCause = risk.CauseRecoveryGuessing
	// A block of the source can start after the risk engine evaluated this submit.
	if until, err := o.e.d.Risk.SourceBlocked(o.ctx, o.q, o.t, in); err != nil || until != nil {
		if until != nil {
			o.problem = o.rateLimited(until)
		}
		return err
	}
	// An unknown identifier has no identity, thus no code of it is correct. The
	// check of an incorrect code does the same database work for the two.
	ok, err := o.checkRecoveryCode(code)
	if err != nil {
		return err
	}
	if !ok || o.d.IdentityID == "" {
		until, err := o.e.d.Risk.CodeFailure(o.ctx, o.q, o.t, in)
		if err != nil {
			return err
		}
		if until != nil {
			o.problem = o.rateLimited(until)
			return nil
		}
		o.status = http.StatusBadRequest
		o.fb.node("recovery_code", msgCodeInvalid)
		return nil
	}
	o.addFactor(methodRecoveryCode, []string{"otp"}, false)
	return o.factorDone()
}

// recoverySatisfied is the rule of the recovery flow. A recovery code is
// sufficient, if the flow has no higher target ACR value. After an email code, the
// rule of a sign-in applies. If the identity has a second factor, the person must
// also use it or a recovery code.
func recoverySatisfied(o *op, m *identityMethods) bool {
	if o.d.Auth.did(methodRecoveryCode) {
		return o.d.Auth.meets(o.d.Auth.TargetACR)
	}
	return signInSatisfied(o, m)
}

// recoveryAuthenticated makes the session, writes the audit event, sends the notice
// to the verified address, and goes to the password_create step or to the
// passkey_enroll step. The identity must be active at this time.
func recoveryAuthenticated(o *op) error {
	ident, err := o.q.GetIdentity(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err != nil || ident.State != "active" {
		return failFlow(o.ctx, o.q, o.t, o.f, o.d, "identity_inactive")
	}
	if err := o.authenticate(ident.ID); err != nil {
		return err
	}
	own := o.own()
	if err := audit.Write(o.ctx, o.q, o.t.ID, audit.Entry{
		Action: "identity.recovered", TargetType: "identity", TargetID: ident.ID,
		Actor:   audit.Actor{Type: audit.ActorIdentity, ID: ident.ID, IP: o.ip},
		Details: map[string]any{"flow_id": o.f.ID, "methods": own.methods()},
	}); err != nil {
		return err
	}
	if addr := verifiedEmailOf(ident); addr != "" {
		if err := o.sendRecovered(addr); err != nil {
			return err
		}
	}
	// The password reset: if the sign_in flow has the password method, the person
	// can set a new password.
	reset, err := o.passwordSignIn()
	if err != nil {
		return err
	}
	if reset {
		next := stepPasswordCreate
		o.f.Step = &next
		o.dirty = true
		return nil
	}
	return o.recoveryFinish(nil)
}

// recoveryFinish goes to the passkey_enroll step with the step message msg (if it is
// not nil), or completes the flow if no new passkey is possible.
func (o *op) recoveryFinish(msg *message) error {
	offer, err := o.recoveryPasskeyOffer(o.d.IdentityID)
	if err != nil {
		return err
	}
	if offer {
		next := stepPasskeyEnroll
		o.f.Step = &next
		o.dirty = true
		if msg != nil {
			o.fb.step = append(o.fb.step, *msg)
		}
		return nil
	}
	return o.complete()
}

// verifiedEmailOf returns the verified email address of the identity, or an empty
// string.
func verifiedEmailOf(i *store.Identity) string {
	for _, idf := range i.Identifiers {
		if idf.Type == "email" && idf.Verified {
			return idf.Value
		}
	}
	return ""
}

// sendRecovered writes the notice of the recovery to the outbox, in the locale of
// the flow.
func (o *op) sendRecovered(addr string) error {
	from := o.t.Settings.EmailFrom
	if from == "" {
		from = "OathID <no-reply@localhost>"
	}
	msg, err := i18n.Render(i18n.ChannelEmail, i18n.KindAccountRecovered, o.d.Locale, nil)
	if err != nil {
		return err
	}
	return events.SendEmail(o.ctx, o.q, o.t.ID, events.Email{From: from, To: addr, Subject: msg.Subject, Text: msg.Text, Kind: i18n.KindAccountRecovered})
}

// recoveryPasskeyOffer makes the options of a new passkey. The options exclude the
// WebAuthn credentials of the identity. It returns false if the sign_in flow of the
// tenant does not have the passkey method. Then a new passkey cannot sign in, and
// the flow completes without the passkey_enroll step.
func (o *op) recoveryPasskeyOffer(identityID string) (bool, error) {
	def, err := o.q.GetFlowDefinition(o.ctx, o.t.ID, typeSignIn)
	if err != nil {
		return false, err
	}
	if !def.Definition.Enabled || !slices.Contains(def.Definition.Methods, methodPasskey) {
		return false, nil
	}
	creds, err := o.q.ListCredentials(o.ctx, o.t.ID, identityID)
	if err != nil {
		return false, err
	}
	var wcs []webauthn.Credential
	for _, c := range creds {
		if !isWebAuthn(c.Type) {
			continue
		}
		var wc webauthn.Credential
		if err := json.Unmarshal(c.Data, &wc); err != nil {
			return false, err
		}
		wcs = append(wcs, wc)
	}
	if err := o.e.beginRegistration(o.t, o.d, wcs); err != nil {
		slog.WarnContext(o.ctx, "passkey enrollment not available", "tenant", o.t.ID, "err", err)
		return false, nil
	}
	return true, nil
}

// buildRecoveryPasskeyEnroll adds the nodes of the passkey_enroll step with the
// text of the recovery.
func buildRecoveryPasskeyEnroll(f *store.Flow, d *flowData, s *step) {
	buildPasskeyEnroll(f, d, s)
	for i := range s.Nodes {
		if s.Nodes[i].Type == "text" && s.Nodes[i].Name == "passkey_offer" {
			m := msgRecoveryPasskeyOffer
			s.Nodes[i].Text = &m
		}
	}
}
