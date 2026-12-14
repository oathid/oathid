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
	registerStep(stepIdentifier, stepDef{handle: handleIdentifier, build: buildIdentifier})
}

// handleIdentifier processes a submit at the identifier step: an identifier with the
// email_code method, or a passkey sign-in.
func handleIdentifier(o *op, values map[string]json.RawMessage) error {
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
}

// buildIdentifier adds the nodes of the identifier step.
func buildIdentifier(f *store.Flow, d *flowData, s *step) {
	ac := "email"
	if f.Type == typeSignIn {
		ac = "username webauthn"
	}
	s.Nodes = append(s.Nodes, inputNode("identifier", "email", true,
		label{Key: "field.identifier", Text: "Email address"}, map[string]string{"autocomplete": ac}))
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
	o.d.IdentityID = ident.ID
	o.d.Identifier = emailOf(ident)
	// The user verification of this assertion counts, not the stored flag of the
	// credential: go-webauthn keeps that flag true after one verification.
	uv := parsed.Response.AuthenticatorData.Flags.HasUserVerified()
	o.addFactor(methodPasskey, webAuthnAMR(uv), uv)
	o.d.PasskeyGet, o.d.PasskeyGetOptions = nil, nil
	return o.factorDone()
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
