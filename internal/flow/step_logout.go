package flow

import (
	"encoding/json"
	"errors"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

func init() {
	registerStep(stepLogout, stepDef{handle: handleLogout, build: buildLogout})
}

// handleLogout processes a submit at the logout step: the action logout or cancel.
func handleLogout(o *op, values map[string]json.RawMessage) error {
	action, ok := str(values, "action")
	if !ok {
		return invalidValue("action")
	}
	if o.d.Logout == nil {
		o.d.Logout = &logoutData{}
	}
	switch action {
	case "logout":
		return o.signOut()
	case "cancel":
		o.d.Logout.Cancelled = true
		return o.complete()
	default:
		return invalidValue("action")
	}
}

// signOut revokes the session of the session cookie, if there is one, with all its
// refresh tokens. The response removes the session cookie. Without a session, the
// flow also completes: the sign-out is idempotent.
func (o *op) signOut() error {
	s, err := o.e.d.Sessions.FromRequest(o.r, o.t)
	if err != nil && !errors.Is(err, session.ErrNoSession) {
		return err
	}
	if s != nil {
		ctx := audit.WithActor(o.ctx, audit.Actor{Type: audit.ActorIdentity, ID: s.IdentityID, IP: o.ip})
		if err := o.e.d.Sessions.Revoke(ctx, o.q, o.t.ID, s, session.CauseSignOut, nil); err != nil {
			return err
		}
		o.d.IdentityID = s.IdentityID
	}
	o.signedOut = true
	return o.complete()
}

// buildLogout adds the nodes of the logout step.
func buildLogout(f *store.Flow, d *flowData, s *step) {
	s.Nodes = append(s.Nodes, node{Type: "text", Name: "logout_request", Text: &message{
		Key: "info.logout_request", Text: "Do you want to sign out?", Type: "info",
	}})
	if d.Logout != nil && d.Logout.ClientName != "" {
		s.Nodes = append(s.Nodes, node{Type: "text", Name: "logout_client", Text: &message{
			Key: "info.logout_client", Text: "{client_name} asks to sign you out.", Type: "info",
			Context: map[string]any{"client_name": d.Logout.ClientName},
		}})
	}
	s.Nodes = append(s.Nodes,
		buttonNode("action", "logout", label{Key: "button.logout", Text: "Sign out"}),
		buttonNode("action", "cancel", lblCancel),
	)
}
