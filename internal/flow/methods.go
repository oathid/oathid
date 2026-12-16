package flow

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// identityMethods are the authentication methods of an identity.
type identityMethods struct {
	ident *store.Identity
	// webauthn are the passkeys and the security keys.
	webauthn []*store.Credential
	totp     []*store.Credential
	email    bool
	// password tells that the identity has a password.
	password bool
	// recoveryLeft is the number of unused recovery codes.
	recoveryLeft int
	// connections are the connections of the accounts of the identity that can
	// confirm a step-up (record 0032, item 75). Only a flow with the choice step
	// step_up reads them.
	connections []string
}

// isWebAuthn tells if the method uses a WebAuthn credential.
func isWebAuthn(method string) bool { return method == methodPasskey || method == methodSecurityKey }

// mfa tells if the identity has a second factor: an authenticator app or a
// security key.
func (m *identityMethods) mfa() bool {
	if len(m.totp) > 0 {
		return true
	}
	for _, c := range m.webauthn {
		if c.Type == store.CredentialSecurityKey {
			return true
		}
	}
	return false
}

// loadMethods reads the identity of the flow and its credentials.
func (o *op) loadMethods() (*identityMethods, error) {
	ident, err := o.q.GetIdentity(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil {
		return nil, err
	}
	creds, err := o.q.ListCredentials(o.ctx, o.t.ID, ident.ID)
	if err != nil {
		return nil, err
	}
	m := &identityMethods{ident: ident, email: emailOf(ident) != ""}
	linked := false
	for _, c := range creds {
		switch c.Type {
		case store.CredentialPasskey, store.CredentialSecurityKey:
			m.webauthn = append(m.webauthn, c)
		case store.CredentialTOTP:
			m.totp = append(m.totp, c)
		case store.CredentialRecoveryCodes:
			m.recoveryLeft += recoveryLeft(c)
		case store.CredentialPassword:
			m.password = true
		case store.CredentialConnection:
			linked = true
		}
	}
	// Only the step step_up uses the connections of the identity.
	if linked && flowKinds[o.f.Type].choiceStep == stepStepUp {
		if m.connections, err = o.stepUpConnections(ident.ID); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// stepUpConnections returns the connections of the accounts of the identity that
// can confirm a step-up (stepUpConnection).
func (o *op) stepUpConnections(identityID string) ([]string, error) {
	ids, err := o.q.ListIdentityConnections(o.ctx, o.t.ID, identityID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, cid := range ids {
		c, err := o.q.GetConnection(o.ctx, o.t.ID, cid)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if stepUpConnection(c) {
			out = append(out, c.ID)
		}
	}
	return out, nil
}

// signInSatisfied is the rule of a sign-in: if the identity has a second factor,
// or if the flow has a target ACR value of AAL2, the factors must give AAL2. Else
// one factor is sufficient.
func signInSatisfied(o *op, m *identityMethods) bool {
	if !o.d.Auth.authenticated() {
		return false
	}
	if m.mfa() {
		return o.d.Auth.meets(session.AAL2)
	}
	return o.d.Auth.meets(o.d.Auth.TargetACR)
}

// signInAuthenticated makes the session and completes the flow. The identity must be
// active at this time: an administrator can disable it after the first factor. A
// kept account at a provider gets the step link_connection first (askLink).
func signInAuthenticated(o *op) error {
	ident, err := o.q.GetIdentity(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if ident == nil || ident.State != "active" {
		return failFlow(o.ctx, o.q, o.t, o.f, o.d, "identity_inactive")
	}
	// The link of the kept account comes after the sign-in to the identity of its
	// address (record 0032, item 30), and before the profile step and the session.
	if asked, err := o.askLink(); asked || err != nil {
		return err
	}
	// The profile step comes before the session. Thus the person cannot use the
	// session without the necessary traits.
	if asked, err := o.askProfile(); asked || err != nil {
		return err
	}
	if err := o.authenticate(o.d.IdentityID); err != nil {
		return err
	}
	return o.complete()
}

// factorDone continues the flow after a completed factor. If the factors are
// sufficient, the flow type continues. Else the flow goes to the choice step, which
// offers the other methods of the identity.
func (o *op) factorDone() error {
	k := flowKinds[o.f.Type]
	m, err := o.loadMethods()
	if err != nil {
		return err
	}
	if err := o.resolveTarget(m); err != nil {
		return err
	}
	if k.rule()(o, m) {
		o.d.Offer, o.d.MFA = nil, false
		if k.authenticated != nil {
			return k.authenticated(o)
		}
		return signInAuthenticated(o)
	}
	choice := k.choiceStep
	if choice == "" {
		choice = stepSecondFactor
	}
	return o.enterChoice(choice, m)
}

// enterChoice sets the choice step: the methods of the identity that the person did
// not use in the flow. For a passkey or a security key, it makes the sign-in
// options with all WebAuthn credentials of the identity.
func (o *op) enterChoice(stepName string, m *identityMethods) error {
	o.d.PasskeyGet, o.d.PasskeyGetOptions = nil, nil
	offer, webauthnCreds, err := o.offerFor(m)
	if err != nil {
		return err
	}
	if len(webauthnCreds) > 0 {
		if err := o.e.beginLoginFor(o.t, o.d, webauthnCreds); err != nil {
			slog.WarnContext(o.ctx, "passkey options not available", "tenant", o.t.ID, "err", err)
			offer = slices.DeleteFunc(offer, func(v string) bool { return v == methodPasskey })
		}
	}
	// If the offered methods cannot satisfy the rule of the flow, the step offers
	// none: it shows that the person cannot continue.
	if !o.canReach(m, offer) {
		offer = nil
		o.d.PasskeyGet, o.d.PasskeyGetOptions = nil, nil
	}
	o.d.Offer, o.d.MFA = offer, m.mfa()
	o.f.Step = &stepName
	o.dirty = true
	return nil
}

// offerFor returns the methods of the identity that the person did not use in the
// flow, and the WebAuthn credentials of the passkey method. It changes nothing.
func (o *op) offerFor(m *identityMethods) ([]string, []*store.Credential, error) {
	var offer []string
	// The flow definition limits the passkeys and the email codes. The settings
	// flow uses the email code only if the sign_in flow has it. The method
	// magic_link also sends email codes. m.email tells that the identity has an
	// owned email address at this time (emailOf).
	emailOK := o.d.has(methodEmailCode) || o.d.has(methodMagicLink)
	if o.f.Type == typeSettings {
		methods, err := signInMethods(o.ctx, o.q, o.t.ID)
		if err != nil {
			return nil, nil, err
		}
		emailOK = slices.ContainsFunc(methods, isEmail)
	}
	// A security key is a second factor: the choice offers it as TOTP. A passkey
	// needs the passkey method of the flow definition.
	var webauthnCreds []*store.Credential
	if !o.d.Auth.did(methodPasskey) && !o.d.Auth.did(methodSecurityKey) {
		for _, c := range m.webauthn {
			if c.Type == store.CredentialSecurityKey || o.d.has(methodPasskey) {
				webauthnCreds = append(webauthnCreds, c)
			}
		}
	}
	if len(webauthnCreds) > 0 {
		offer = append(offer, methodPasskey)
	}
	if len(m.totp) > 0 && !o.d.Auth.did(methodTOTP) {
		offer = append(offer, methodTOTP)
	}
	// After a password, an SMS code or an upstream sign-in, an identity with a second
	// factor must use that factor: one of these with an email code is not
	// sufficient. Else a person with the password (or the phone) and the email
	// account does not need the second factor. The account at a provider often is
	// the email account.
	firstOnly := o.d.Auth.did(methodPassword) || o.d.Auth.did(methodSMSCode) || o.d.Auth.did(methodConnection)
	if m.email && emailOK && !o.d.Auth.didEmail() && !(m.mfa() && firstOnly) {
		offer = append(offer, methodEmailCode)
	}
	pwOK, err := o.passwordStepUp(m)
	if err != nil {
		return nil, nil, err
	}
	if pwOK {
		offer = append(offer, methodPassword)
	}
	if o.connectionStepUp(m) {
		offer = append(offer, methodConnection)
	}
	if m.recoveryLeft > 0 && !o.d.Auth.did(methodRecoveryCode) {
		offer = append(offer, methodRecoveryCode)
	}
	return offer, webauthnCreds, nil
}

// passwordStepUp tells if the step_up step can offer the password (record 0032). The
// identity must have a password, and the sign_in flow must have the password method.
// The password is possible only for a recent sign-in, not for a target ACR value above
// AAL1. Thus an identity with only a password can confirm a change after the
// maximum age, but a password does not help to get AAL2. The second_factor step
// never offers the password: it is a first factor.
func (o *op) passwordStepUp(m *identityMethods) (bool, error) {
	if !m.password || o.d.Auth.did(methodPassword) || flowKinds[o.f.Type].choiceStep != stepStepUp ||
		!session.MeetsACR(session.AAL1, o.d.Auth.TargetACR) {
		return false, nil
	}
	// The settings flow has its own definition: the password method of the sign_in
	// flow applies. The step_up flow has the definition of the sign_in flow.
	if o.f.Type == typeSettings {
		return o.passwordSignIn()
	}
	return o.d.has(methodPassword), nil
}

// connectionStepUp tells if the step step_up can offer the redirect nodes of the
// connections of the identity (record 0032, item 75). As for the password, this
// applies only to a recent sign-in: not to a target ACR value above AAL1. The flow
// must be able to have redirect nodes (redirectsAllowed).
func (o *op) connectionStepUp(m *identityMethods) bool {
	return len(m.connections) > 0 && !o.d.Auth.did(methodConnection) && flowKinds[o.f.Type].choiceStep == stepStepUp &&
		session.MeetsACR(session.AAL1, o.d.Auth.TargetACR) && redirectsAllowed(o.f, o.d)
}

func (d *flowData) offers(method string) bool {
	for _, m := range d.Offer {
		if m == method {
			return true
		}
	}
	return false
}

// handleChoice processes a submit at a choice step: a passkey, a method with its
// values, or the cancel action.
func handleChoice(o *op, values map[string]json.RawMessage) error {
	if action, found := values["action"]; found {
		var a string
		if err := json.Unmarshal(action, &a); err != nil || a != "cancel" {
			return invalidValue("action")
		}
		if k := flowKinds[o.f.Type]; k.cancel != nil {
			return k.cancel(o)
		}
		return o.cancelChoice()
	}
	if raw, ok := values["passkey"]; ok {
		if !o.d.offers(methodPasskey) {
			return invalidValue("passkey")
		}
		return o.passkeyFactor(raw)
	}
	method, ok := str(values, "method")
	if !ok || !o.d.offers(method) {
		return invalidValue("method")
	}
	switch method {
	case methodTOTP:
		code, ok := str(values, "totp_code")
		if !ok {
			return invalidValue("totp_code")
		}
		return o.totpFactor(code)
	case methodEmailCode:
		return o.emailFactor()
	case methodRecoveryCode, methodPassword:
		next := stepRecoveryCode
		if method == methodPassword {
			next = stepPassword
		}
		o.f.Step = &next
		o.dirty = true
		return nil
	}
	return invalidValue("method")
}

// toChoice returns to the choice step of the flow type, with the methods of the
// identity. The back action of the steps recovery_code and password uses it.
func (o *op) toChoice() error {
	m, err := o.loadMethods()
	if err != nil {
		return err
	}
	choice := flowKinds[o.f.Type].choiceStep
	if choice == "" {
		choice = stepSecondFactor
	}
	return o.enterChoice(choice, m)
}

// buildChoice adds the nodes of a choice step after the intro text node. If the step
// offers no method, it has only the text node step_up_unavailable and the cancel
// button.
func buildChoice(d *flowData, s *step, intro node, cancel *label) {
	if len(d.Offer) == 0 {
		m := msgACRUnavailable
		l := lblCancel
		if cancel != nil {
			l = *cancel
		}
		s.Nodes = append(s.Nodes, node{Type: "text", Name: "step_up_unavailable", Text: &m}, buttonNode("action", "cancel", l))
		return
	}
	s.Nodes = append(s.Nodes, intro)
	for _, method := range d.Offer {
		switch method {
		case methodPasskey:
			if len(d.PasskeyGetOptions) > 0 {
				l := lblSecurityKey
				s.Nodes = append(s.Nodes, node{
					Type: "passkey", Name: "passkey", Group: "passkey", Ceremony: "get", Mediation: "optional",
					Options: d.PasskeyGetOptions, Label: &l,
				})
			}
		case methodTOTP:
			n := inputNode("totp_code", "code", false, lblTOTPCode, totpAttributes())
			n.Group = "totp"
			b := buttonNode("method", methodTOTP, lblContinue)
			b.Group = "totp"
			s.Nodes = append(s.Nodes, n, b)
		case methodEmailCode:
			b := buttonNode("method", methodEmailCode, lblEmailCode)
			b.Group = "email"
			s.Nodes = append(s.Nodes, b)
		case methodPassword:
			b := buttonNode("method", methodPassword, lblPasswordButton)
			b.Group = "password"
			s.Nodes = append(s.Nodes, b)
		case methodConnection:
			s.Nodes = append(s.Nodes, redirectNodes(d, "connection")...)
		case methodRecoveryCode:
			b := buttonNode("method", methodRecoveryCode, lblUseRecoveryCode)
			b.Group = "recovery_code"
			s.Nodes = append(s.Nodes, b)
		}
	}
	if cancel != nil {
		s.Nodes = append(s.Nodes, buttonNode("action", "cancel", *cancel))
	}
}

// totpAttributes are the HTML attributes of a TOTP code input.
func totpAttributes() map[string]string {
	return map[string]string{"autocomplete": "one-time-code", "inputmode": "numeric", "maxlength": "6", "pattern": "[0-9]{6}"}
}

// emailFactor sends an email code to the email address of the identity and goes to
// the code step. After a sign-in with a phone number, the email address of the
// identity becomes the identifier of the flow. A flow of the current session (the
// types `settings` and `step_up`) reads the owned email address of the identity at
// the time of the send (useOwnedEmail). Without an owned email address, the
// identity gets no email code.
func (o *op) emailFactor() error {
	if phone := o.d.phone(); phone || flowKinds[o.f.Type].session {
		if ok, err := o.useOwnedEmail(); err != nil || !ok {
			if err != nil {
				return err
			}
			return invalidValue("method")
		}
		if phone {
			// The SMS of the first factor does not count as an email of the flow.
			o.d.CodeSentAt, o.d.Resends = nil, 0
		}
	}
	// A source with a block after incorrect codes gets no new code.
	if until, err := o.e.d.Risk.SourceBlocked(o.ctx, o.q, o.t, o.riskInput()); err != nil || until != nil {
		if until != nil {
			o.problem = o.rateLimited(until)
		}
		return err
	}
	// Each email of the flow counts as a resend, thus a loop of cancel and email
	// code cannot send more emails than a code step.
	if o.d.CodeSentAt != nil {
		if o.d.Resends >= maxResends || o.now.Sub(*o.d.CodeSentAt) < resendInterval {
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgResendLimit)
			return nil
		}
	}
	if minutes, err := o.codeSendWait(o.d.codeAddress(), o.d.IdentityID); err != nil || minutes > 0 {
		if minutes > 0 {
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgCodeWait(minutes))
		}
		return err
	}
	if o.d.CodeSentAt != nil {
		o.d.Resends++
	}
	// The email of a choice step has the code only, without a sign-in link.
	o.d.NoCode, o.d.LinkChosen = false, false
	if err := o.issueCode(true); err != nil {
		return err
	}
	next := stepCode
	o.f.Step = &next
	o.dirty = true
	return nil
}

// useOwnedEmail sets the identifier of the flow to the owned email address of the
// identity at this time (emailOf). It does not use the identifier that the flow
// copied at its start. It returns false if the identity has no owned email address.
func (o *op) useOwnedEmail() (bool, error) {
	ident, err := o.q.GetIdentity(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil {
		return false, err
	}
	email := emailOf(ident)
	if email == "" {
		return false, nil
	}
	o.d.setIdentifier(identity.TypeEmail, email)
	o.dirty = true
	return true, nil
}

// totpFactor does a check of a TOTP code of the identity. Incorrect codes count for
// each identity in the risk engine.
func (o *op) totpFactor(code string) error {
	in := o.riskInput()
	until, err := o.e.d.Risk.FactorBlocked(o.ctx, o.q, o.t, in, risk.CauseTOTPGuessing)
	if err != nil {
		return err
	}
	if until != nil {
		o.problem = o.rateLimited(until)
		return nil
	}
	ok, err := o.checkTOTP(code)
	if err != nil {
		return err
	}
	if !ok {
		until, err := o.e.d.Risk.FactorFailure(o.ctx, o.q, o.t, in, risk.CauseTOTPGuessing)
		if err != nil {
			return err
		}
		if until != nil {
			o.problem = o.rateLimited(until)
			return nil
		}
		o.status = http.StatusBadRequest
		o.fb.node("totp_code", msgCodeInvalid)
		return nil
	}
	o.addFactor(methodTOTP, []string{"otp"}, false)
	return o.factorDone()
}

// passkeyFactor does a check of an assertion of a WebAuthn credential of the
// identity at a choice step.
func (o *op) passkeyFactor(raw json.RawMessage) error {
	m, err := o.loadMethods()
	if err != nil {
		return err
	}
	fail := func(reason error) error {
		slog.InfoContext(o.ctx, "passkey factor failed", "tenant", o.t.ID, "flow", o.f.ID, "err", reason)
		o.status = http.StatusBadRequest
		o.fb.node("passkey", msgPasskeyInvalid)
		if err := o.e.beginLoginFor(o.t, o.d, m.webauthn); err == nil {
			o.dirty = true
		}
		return nil
	}
	if o.d.PasskeyGet == nil || len(m.webauthn) == 0 {
		return fail(errors.New("no passkey session"))
	}
	wa, err := o.e.webAuthnVerify(o.ctx, o.t)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return fail(err)
	}
	user, err := waUserOf(m.ident, m.webauthn)
	if err != nil {
		return err
	}
	wc, err := wa.ValidateLogin(user, *o.d.PasskeyGet, parsed)
	if err != nil {
		return fail(err)
	}
	if wc.Authenticator.CloneWarning {
		return fail(errors.New("the sign counter of the credential went back"))
	}
	var cred *store.Credential
	for _, c := range m.webauthn {
		if string(c.WebAuthnID) == string(wc.ID) {
			cred = c
		}
	}
	if cred == nil {
		return fail(errors.New("unknown credential"))
	}
	data, err := json.Marshal(wc)
	if err != nil {
		return err
	}
	if err := o.q.UpdateCredentialUse(o.ctx, o.t.ID, cred.ID, data, o.now); err != nil {
		return err
	}
	o.d.PasskeyGet, o.d.PasskeyGetOptions = nil, nil
	// The user verification of this assertion counts, not the stored flag of the
	// credential: go-webauthn keeps that flag true after one verification.
	uv := parsed.Response.AuthenticatorData.Flags.HasUserVerified()
	o.addFactor(cred.Type, webAuthnAMR(uv), uv)
	return o.factorDone()
}

// waUserOf returns the WebAuthn user of an identity with its WebAuthn credentials.
func waUserOf(ident *store.Identity, creds []*store.Credential) (*waUser, error) {
	u := &waUser{id: []byte(ident.ID), name: emailOf(ident)}
	for _, c := range creds {
		var wc webauthn.Credential
		if err := json.Unmarshal(c.Data, &wc); err != nil {
			return nil, err
		}
		u.creds = append(u.creds, wc)
	}
	return u, nil
}
