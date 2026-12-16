package flow

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

func init() {
	registerStep(stepPasskeyEnroll, stepDef{handle: handlePasskeyEnroll, build: buildPasskeyEnroll})
}

// handlePasskeyEnroll processes a submit at the passkey_enroll step: a new passkey,
// or the skip action.
func handlePasskeyEnroll(o *op, values map[string]json.RawMessage) error {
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

// buildPasskeyEnroll adds the nodes of the passkey_enroll step.
func buildPasskeyEnroll(f *store.Flow, d *flowData, s *step) {
	s.Nodes = append(s.Nodes, node{Type: "text", Name: "passkey_offer", Text: &message{
		Key: "info.passkey_offer", Text: "Add a passkey to sign in faster next time.", Type: "info",
	}})
	if len(d.PasskeyCreateOptions) > 0 {
		s.Nodes = append(s.Nodes, node{
			Type: "passkey", Name: "passkey", Ceremony: "create", Mediation: "optional",
			Options: d.PasskeyCreateOptions, Label: &label{Key: "button.passkey_create", Text: "Add a passkey"},
		})
	}
	s.Nodes = append(s.Nodes, buttonNode("action", "skip", label{Key: "button.skip", Text: "Not now"}))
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
	wa, err := o.e.webAuthnVerify(o.ctx, o.t)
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
	// Each path that adds a credential holds the row lock of the identity (proof.go).
	if _, err := o.q.GetIdentityForUpdate(o.ctx, o.t.ID, o.d.IdentityID); err != nil {
		return err
	}
	if ok, err := o.mayWriteCredential(o.d.IdentityID); err != nil || !ok {
		if err != nil {
			return err
		}
		return fail(errCredentialRefused)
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
