package flow

import (
	"encoding/json"
	"net/http"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

// The account deletion (issue #23): the group delete of the settings step, then the
// step delete_account with a confirmation. The deletion must have a recent
// authentication (record 0024), as a change of a credential. It removes the identity
// and its personal data, ends all sessions, and gives the result signed_out.

// stepDeleteAccount is the confirmation step of the account deletion.
const stepDeleteAccount = "delete_account"

// The labels and messages of the account deletion.
var (
	msgDeleteInfo      = message{Key: "info.delete_account", Text: "You can delete your account and all its data.", Type: "info"}
	lblDeleteAccount   = label{Key: "button.delete_account", Text: "Delete the account"}
	msgDeleteWarning   = message{Key: "info.delete_warning", Text: "OathID deletes your account and all its data. You cannot undo this.", Type: "info"}
	lblConfirmDelete   = label{Key: "field.confirm_delete", Text: "I want to delete my account"}
	lblDelete          = label{Key: "button.delete", Text: "Delete"}
	msgConfirmRequired = message{Key: "error.confirm_required", Text: "Select the box to confirm.", Type: "error"}
)

func init() {
	registerStep(stepDeleteAccount, stepDef{handle: handleDeleteAccount, build: buildDeleteAccount})
}

// buildDeleteGroup adds the group delete of the settings step.
func buildDeleteGroup(s *step) {
	m := msgDeleteInfo
	b := buttonNode("action", "delete_account", lblDeleteAccount)
	b.Group = "delete"
	s.Nodes = append(s.Nodes, node{Type: "text", Name: "delete_info", Group: "delete", Text: &m}, b)
}

// toDeleteAccount goes to the confirmation step. The caller made sure that the
// authentication of the session is recent.
func (o *op) toDeleteAccount() error {
	next := stepDeleteAccount
	o.f.Step = &next
	o.dirty = true
	return nil
}

// buildDeleteAccount adds the nodes of the step delete_account.
func buildDeleteAccount(f *store.Flow, d *flowData, s *step) {
	m := msgDeleteWarning
	s.Nodes = append(s.Nodes,
		node{Type: "text", Name: "delete_warning", Text: &m},
		inputNode("confirm", "checkbox", true, lblConfirmDelete, nil),
		buttonNode("action", "delete", lblDelete),
		buttonNode("action", "cancel", lblCancel),
	)
}

// confirmed tells if the value of the checkbox confirm is true: the JSON value true,
// or the string "true" or "on" (the value of an HTML checkbox without a value
// attribute).
func confirmed(raw json.RawMessage) bool {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b
	}
	var s string
	return json.Unmarshal(raw, &s) == nil && (s == "true" || s == "on")
}

// handleDeleteAccount processes a submit at the step delete_account: the action
// delete with the checkbox confirm, or the action cancel.
func handleDeleteAccount(o *op, values map[string]json.RawMessage) error {
	a, ok := str(values, "action")
	if !ok || (a != "delete" && a != "cancel") {
		return invalidValue("action")
	}
	if a == "cancel" {
		return o.toSettings(nil)
	}
	if !confirmed(values["confirm"]) {
		o.status = http.StatusBadRequest
		o.fb.node("confirm", msgConfirmRequired)
		return nil
	}
	// The person can stay at this step longer than the maximum age. Then the flow
	// goes to the step_up step, and the person confirms again after it.
	recent, err := o.recentAuthentication()
	if err != nil {
		return err
	}
	if !recent {
		return o.requireRecentAuthentication(map[string]json.RawMessage{"action": json.RawMessage(`"delete_account"`)})
	}
	return o.deleteAccount()
}

// deleteAccount removes the identity and its personal data, ends all its sessions
// and refresh tokens, and completes the flow with the result signed_out. The
// response removes the session cookie. The flow keeps only IDs. The audit events of
// the deletion have the identity as the actor, without the IP address.
func (o *op) deleteAccount() error {
	o.ctx = audit.WithActor(o.ctx, audit.Actor{Type: audit.ActorIdentity, ID: o.d.IdentityID})
	if err := identity.DeleteInFlow(o.ctx, o.q, o.t.ID, o.d.IdentityID, o.f.ID); err != nil {
		return err
	}
	o.signedOut = true
	o.sess, o.token = nil, ""
	if err := o.complete(); err != nil {
		return err
	}
	d := o.d
	d.Identifier, d.Name, d.EmailChange, d.Offer = "", "", nil, nil
	d.PasskeyGet, d.PasskeyGetOptions, d.PasskeyCreate, d.PasskeyCreateOptions = nil, nil, nil, nil
	d.SecurityKeyCreate, d.SecurityKeyCreateOptions = nil, nil
	o.dirty = true
	return nil
}
