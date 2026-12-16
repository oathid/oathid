package flow

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

func init() {
	registerStep(stepIdentifier, stepDef{handle: handleIdentifier, build: buildIdentifier, view: viewIdentifier})
}

// handleIdentifier processes a submit at the identifier step: an identifier with the
// email_code, the magic_link, the sms_code or the password method, or a passkey
// sign-in.
func handleIdentifier(o *op, values map[string]json.RawMessage) error {
	o.d.LinkChosen = false
	if raw, ok := values["passkey"]; ok {
		if o.f.Type != typeSignIn || !o.d.has(methodPasskey) {
			return invalidValue("passkey")
		}
		return o.passkeyLogin(raw)
	}
	// Without the value method, the code method of the flow applies: email_code, else
	// sms_code, else magic_link.
	method := methodEmailCode
	switch {
	case o.d.has(methodEmailCode):
	case o.d.has(methodSMSCode):
		method = methodSMSCode
	case o.d.has(methodMagicLink):
		method = methodMagicLink
	}
	if m, found := values["method"]; found {
		if err := json.Unmarshal(m, &method); err != nil || (method != methodEmailCode && method != methodPassword &&
			method != methodSMSCode && method != methodMagicLink) {
			return invalidValue("method")
		}
	}
	// If the flow has an email code method and sms_code, the type of the identifier
	// selects the code method. A UI sends the value of the first button when the
	// person pushes Enter.
	if method != methodPassword && o.d.has(methodSMSCode) && (o.d.has(methodEmailCode) || o.d.has(methodMagicLink)) {
		raw, _ := str(values, "identifier")
		if typ, _, ok := o.d.normalizeIdentifier(raw); ok {
			switch {
			case typ == identity.TypePhone:
				method = methodSMSCode
			case method == methodSMSCode && o.d.has(methodEmailCode):
				method = methodEmailCode
			case method == methodSMSCode:
				method = methodMagicLink
			}
		}
	}
	if !o.d.has(method) || ((method == methodPassword || method == methodMagicLink) && !signInOrRegistration(o.f.Type)) ||
		(method == methodSMSCode && !signInOrRegistration(o.f.Type) && o.f.Type != typeVerification) {
		return invalidValue("method")
	}
	o.method = method
	// An email address with a domain of a connection goes to that connection, for
	// each method (record 0032, item 32).
	raw, _ := str(values, "identifier")
	if routed, err := o.routeDomain(raw); routed || err != nil {
		return err
	}
	// A native flow gets the code only: the browser that opens a link does not have
	// the PKCE verifier of the app.
	o.d.LinkChosen = method == methodMagicLink && o.f.Mode == modeBrowser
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
	if method == methodPassword {
		return o.passwordIdentifier(raw, name)
	}
	return o.identifier(raw, name)
}

// buildIdentifier adds the nodes of the identifier step. A sign_in flow that keeps an
// account for a link starts with the text node connection_link_hint.
func buildIdentifier(f *store.Flow, d *flowData, s *step) {
	s.Nodes = append(s.Nodes, linkHintNodes(f, d)...)
	s.Nodes = append(s.Nodes, identifierInput(f, d))
	if f.Type == typeRegistration {
		s.Nodes = append(s.Nodes, inputNode("name", "text", false,
			label{Key: "field.name", Text: "Name"}, map[string]string{"autocomplete": "name"}))
	}
	if f.Type == typeSignIn && d.has(methodPasskey) && len(d.PasskeyGetOptions) > 0 {
		s.Nodes = append(s.Nodes, node{
			Type: "passkey", Name: "passkey", Ceremony: "get", Mediation: "conditional",
			Options: d.PasskeyGetOptions, Label: &label{Key: "button.passkey", Text: "Sign in with a passkey"},
		})
	}
	if d.has(methodEmailCode) {
		s.Nodes = append(s.Nodes, buttonNode("method", methodEmailCode, label{Key: "button.email_code", Text: "Email me a code"}))
	}
	switch {
	case !d.has(methodPassword):
	case f.Type == typeSignIn:
		s.Nodes = append(s.Nodes, buttonNode("method", methodPassword, lblPasswordButton))
	case f.Type == typeRegistration:
		s.Nodes = append(s.Nodes, buttonNode("method", methodPassword, lblPasswordRegister))
	}
	if d.has(methodSMSCode) {
		s.Nodes = append(s.Nodes, buttonNode("method", methodSMSCode, lblSMSCode))
	}
	if d.has(methodMagicLink) && signInOrRegistration(f.Type) {
		s.Nodes = append(s.Nodes, buttonNode("method", methodMagicLink, lblMagicLink))
	}
	s.Nodes = append(s.Nodes, redirectNodes(d, "")...)
}

// signInOrRegistration tells if the flow type is sign_in or registration: the flow
// types of the methods password and magic_link.
func signInOrRegistration(flowType string) bool {
	return flowType == typeSignIn || flowType == typeRegistration
}

// identifier processes the identifier step with a code: an email code to an email
// address, or an SMS code to a phone number. The response is the same for a known
// and an unknown identifier. With the sign-in form uniform, the time is also the same
// (uniform.go).
func (o *op) identifier(raw, name string) error {
	typ, value, ok := o.parseIdentifier(raw, o.method, true)
	if !ok {
		return nil
	}
	if utf8.RuneCountInString(name) > 200 {
		o.status = http.StatusBadRequest
		o.fb.node("name", msgNameInvalid)
		return nil
	}
	// An unverified identifier from a hook or a connection gives no sign-in: the
	// identifier is unknown.
	idf, err := o.q.FindSignInIdentifier(o.ctx, o.t.ID, typ, value)
	known := ""
	switch {
	case err == nil:
		known = idf.IdentityID
	case !errors.Is(err, store.ErrNotFound):
		return err
	}
	// An unknown identifier does the same reads as a known identifier.
	ident, err := o.readIdentity(known)
	if err != nil {
		return err
	}
	// The registration flow takes an unverified identifier of an identity that is
	// not invited: for the registration, the identifier is unknown (proof.go).
	if o.f.Type == typeRegistration {
		takes, err := o.registrationTakes(ident, idf)
		if err != nil {
			return err
		}
		if takes {
			ident, idf = nil, nil
		}
	}
	// The verification flow sends a code to an unverified identifier only if the
	// code can prove it (proof.go).
	proves := true
	if ident != nil && o.f.Type == typeVerification {
		if proves, err = o.verificationProves(ident, idf); err != nil {
			return err
		}
	}
	// No lock stops the email codes of an identifier (record 0023). Thus the response
	// is the same for a known and an unknown identifier. The wait between the codes
	// of an identifier also applies to the two.
	identityID := ""
	if ident != nil {
		identityID = ident.ID
	}
	if minutes, err := o.codeSendWait(value, identityID); err != nil || minutes > 0 {
		if minutes > 0 {
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgCodeWait(minutes))
		}
		return err
	}
	o.d.setIdentifier(typ, value)
	send := false
	verifiedOnly := flowKinds[o.f.Type].verifiedOnly
	// With the sign-in form uniform, the sign_in flow does not register.
	uniform := o.uniform()
	switch {
	case uniform && o.f.Type == typeRegistration && ident != nil && ident.State == "active":
		// A known address gets the email account_exists in place of a code. A
		// disabled identity gets no email, as in the sign_in flow (a decoy entry).
		o.d.NoCode, o.d.AccountExists = true, ident.ID
	case ident != nil && ident.State == "active" && (!verifiedOnly || idf.Verified) && proves:
		o.d.IdentityID = ident.ID
		send = true
	case ident != nil:
		o.d.NoCode = true
	case !verifiedOnly && o.f.Type != typeVerification && (o.f.Type == typeRegistration || (o.d.Def.RegistrationEnabled && !uniform)):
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
	wa, err := o.e.webAuthnVerify(o.ctx, o.t)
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
		// No lock of the risk engine stops a passkey sign-in.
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
	o.d.IdentityID = ident.ID
	o.d.setIdentifier(identity.TypeEmail, emailOf(ident))
	// The user verification of this assertion counts, not the stored flag of the
	// credential: go-webauthn keeps that flag true after one verification.
	uv := parsed.Response.AuthenticatorData.Flags.HasUserVerified()
	o.addFactor(methodPasskey, webAuthnAMR(uv), uv)
	o.d.PasskeyGet, o.d.PasskeyGetOptions = nil, nil
	return o.factorDone()
}

// emailOf returns the email address of the identity for its codes and its
// notices, or an empty string (addressOf).
func emailOf(i *store.Identity) string {
	return addressOf(i, identity.TypeEmail)
}

// addressOf returns the identifier of the type that is an address of the identity,
// or an empty string. A verified identifier comes first. An unverified identifier
// counts only if it is owned (store.Identifier.Owned). An unverified identifier from
// a hook, a connection or the profile step can be the address of a different person.
// Thus it gets no code and no notice of the identity.
func addressOf(i *store.Identity, typ string) string {
	owned := ""
	for _, idf := range i.Identifiers {
		if idf.Type != typ || !idf.Owned() {
			continue
		}
		if idf.Verified {
			return idf.Value
		}
		if owned == "" {
			owned = idf.Value
		}
	}
	return owned
}
