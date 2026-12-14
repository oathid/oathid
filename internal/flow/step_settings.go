package flow

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

func init() {
	registerStep(stepSettings, stepDef{handle: handleSettings, build: buildSettings, view: viewSettings})
}

// settingsView is the data of the settings step for one render. The flow does not
// store it.
type settingsView struct {
	creds []*store.Credential
}

// viewSettings reads the credentials of the identity.
func viewSettings(v *viewCtx) error {
	creds, err := v.e.d.Store.Q().ListCredentials(v.ctx, v.t.ID, v.d.IdentityID)
	if err != nil {
		return err
	}
	v.d.settings = &settingsView{creds: creds}
	return nil
}

// credentialName returns the name of a credential, or the default name of its type.
func credentialName(c *store.Credential) string {
	if c.Name != nil && *c.Name != "" {
		return *c.Name
	}
	switch c.Type {
	case store.CredentialSecurityKey:
		return "Security key"
	case store.CredentialTOTP:
		return "Authenticator app"
	}
	return "Passkey"
}

// credentialNodes returns the text node and the remove button of a credential.
func credentialNodes(c *store.Credential, group string) []node {
	var last any
	if c.LastUsedAt != nil {
		last = c.LastUsedAt.UTC().Format(time.RFC3339)
	}
	text := node{Type: "text", Name: "credential." + c.ID, Group: group, Text: credentialText(map[string]any{
		"credential_id": c.ID, "type": c.Type, "name": credentialName(c),
		"created_at": c.CreatedAt.UTC().Format(time.RFC3339), "last_used_at": last,
	})}
	remove := buttonNode("remove_credential", c.ID, lblRemove)
	remove.Group = group
	return []node{text, remove}
}

// buildSettings adds the nodes of the settings step: the groups passkey and totp,
// and the done button.
func buildSettings(f *store.Flow, d *flowData, s *step) {
	var creds []*store.Credential
	if d.settings != nil {
		creds = d.settings.creds
	}
	hasTOTP := false
	for _, c := range creds {
		if c.Type == store.CredentialPasskey {
			s.Nodes = append(s.Nodes, credentialNodes(c, "passkey")...)
		}
	}
	if d.has(methodPasskey) && len(d.PasskeyCreateOptions) > 0 {
		l := lblPasskeyCreate
		s.Nodes = append(s.Nodes, node{
			Type: "passkey", Name: "passkey", Group: "passkey", Ceremony: "create", Mediation: "optional",
			Options: d.PasskeyCreateOptions, Label: &l,
		})
	}
	for _, c := range creds {
		if c.Type == store.CredentialTOTP {
			hasTOTP = true
			s.Nodes = append(s.Nodes, credentialNodes(c, "totp")...)
		}
	}
	if d.has(methodTOTP) && !hasTOTP {
		b := buttonNode("action", "add_totp", lblTOTPAdd)
		b.Group = "totp"
		s.Nodes = append(s.Nodes, b)
	}
	s.Nodes = append(s.Nodes, buttonNode("action", "done", lblDone))
}

// handleSettings processes a submit at the settings step. Each change of a
// credential needs a recent authentication.
func handleSettings(o *op, values map[string]json.RawMessage) error {
	if raw, found := values["action"]; found {
		var a string
		if err := json.Unmarshal(raw, &a); err != nil {
			return invalidValue("action")
		}
		switch a {
		case "done":
			return o.complete()
		case "add_totp":
			if !o.d.has(methodTOTP) {
				return invalidValue("action")
			}
		default:
			return invalidValue("action")
		}
	} else if _, found := values["remove_credential"]; found {
		if _, ok := str(values, "remove_credential"); !ok {
			return invalidValue("remove_credential")
		}
	} else if _, found := values["passkey"]; found {
		if !o.d.has(methodPasskey) {
			return invalidValue("passkey")
		}
	} else {
		return invalidValue("action")
	}
	return o.requireRecentAuthentication(values)
}

// applySettings applies a change of the settings step. The caller made sure that
// the authentication of the session is recent.
func applySettings(o *op, values map[string]json.RawMessage) error {
	if raw, found := values["passkey"]; found {
		return o.addSettingsPasskey(raw)
	}
	if cid, ok := str(values, "remove_credential"); ok {
		return o.removeCredential(cid)
	}
	if a, _ := str(values, "action"); a == "add_totp" {
		return o.startTOTPEnroll()
	}
	return invalidValue("action")
}

// credentialActor is the actor of a change by the person.
func (o *op) credentialActor() audit.Actor {
	return audit.Actor{Type: audit.ActorIdentity, ID: o.d.IdentityID, IP: o.ip}
}

// credentialChanged writes the audit event and the event of a new or a removed
// credential.
func (o *op) credentialChanged(added bool, c *store.Credential) error {
	action, typ := "credential.added", events.CredentialAdded
	if !added {
		action, typ = "credential.removed", events.CredentialRemoved
	}
	if err := audit.Write(o.ctx, o.q, o.t.ID, audit.Entry{
		Action: action, TargetType: "credential", TargetID: c.ID, Actor: o.credentialActor(),
		Details: map[string]any{"identity_id": o.d.IdentityID, "credential_type": c.Type},
	}); err != nil {
		return err
	}
	return events.Emit(o.ctx, o.q, o.t.ID, typ, o.d.IdentityID, map[string]any{
		"identity_id": o.d.IdentityID, "credential_id": c.ID, "credential_type": c.Type,
		"actor": map[string]any{"type": audit.ActorIdentity, "id": o.d.IdentityID},
	})
}

// addSettingsPasskey registers a new passkey of the identity.
func (o *op) addSettingsPasskey(raw json.RawMessage) error {
	fail := func(reason error) error {
		slog.InfoContext(o.ctx, "passkey registration failed", "tenant", o.t.ID, "flow", o.f.ID, "err", reason)
		if err := o.toSettings(nil); err != nil {
			return err
		}
		o.status = http.StatusBadRequest
		o.fb.node("passkey", msgPasskeyInvalid)
		return nil
	}
	if o.d.PasskeyCreate == nil {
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
		TenantID: o.t.ID, ID: id.New(id.Credential), IdentityID: o.d.IdentityID, Type: store.CredentialPasskey,
		WebAuthnID: wc.ID, Data: data,
	}
	if err := o.q.CreateCredential(o.ctx, c); err != nil {
		return err
	}
	if err := o.credentialChanged(true, c); err != nil {
		return err
	}
	m := msgCredentialAdded
	return o.toSettings(&m)
}

// removeCredential removes a credential of the identity. It refuses the removal of
// the last sign-in method.
func (o *op) removeCredential(credentialID string) error {
	// The row lock of the identity makes the count of the passkeys safe against a
	// removal in a second flow.
	if _, err := o.q.GetIdentityForUpdate(o.ctx, o.t.ID, o.d.IdentityID); err != nil {
		return err
	}
	creds, err := o.q.ListCredentials(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil {
		return err
	}
	var target *store.Credential
	passkeys := 0
	for _, c := range creds {
		if c.ID == credentialID {
			target = c
		}
		if c.Type == store.CredentialPasskey {
			passkeys++
		}
	}
	if target == nil || target.Type == store.CredentialRecoveryCodes {
		return invalidValue("remove_credential")
	}
	if target.Type == store.CredentialPasskey && passkeys == 1 {
		emailOK, err := o.emailSignIn()
		if err != nil {
			return err
		}
		if !emailOK {
			if err := o.toSettings(nil); err != nil {
				return err
			}
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgLastMethod)
			return nil
		}
	}
	if err := o.q.DeleteCredential(o.ctx, o.t.ID, o.d.IdentityID, target.ID); err != nil {
		return err
	}
	if err := o.credentialChanged(false, target); err != nil {
		return err
	}
	m := msgCredentialGone
	return o.toSettings(&m)
}

// emailSignIn tells if the identity can sign in with an email code: the sign_in flow
// has the email_code method and the identity has an email address.
func (o *op) emailSignIn() (bool, error) {
	def, err := o.q.GetFlowDefinition(o.ctx, o.t.ID, typeSignIn)
	if err != nil {
		return false, err
	}
	hasEmail := false
	for _, m := range def.Definition.Methods {
		if m == methodEmailCode {
			hasEmail = true
		}
	}
	return hasEmail && o.d.Identifier != "", nil
}
