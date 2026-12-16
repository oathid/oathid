package flow

import (
	"errors"
	"log/slog"

	"github.com/oathid/oathid/internal/store"
)

// errCredentialRefused is the cause of a refused credential write
// (mayWriteCredential).
var errCredentialRefused = errors.New("flow: the flow did not authenticate the identity")

// mayWriteCredential tells if the flow can add, replace or remove a credential of
// the identity identityID. Each writer of a credential from the state of a flow
// calls it near the write. A writer that takes the row lock of the identity calls
// it after the lock. The flow must authenticate that identity first. One of these
// conditions must be true:
//
//   - This operation made the identity: a registration, a sign-up through a
//     connection or a migration of a credential (op.created). The same
//     operation adds a factor of the new identity. Thus a subsequent step of the
//     flow uses the rule of the factors.
//   - The flow belongs to an active session of the identity, for example the
//     settings flow. Each request of such a flow comes with that session
//     (checkSession).
//   - The person completed a factor of the identity in the flow
//     (authState.authenticatedAs).
//
// A refusal logs the cause at info level, without credential data.
func (o *op) mayWriteCredential(identityID string) (bool, error) {
	ok, err := o.authenticatedFor(identityID)
	if err != nil {
		return false, err
	}
	if !ok {
		step := ""
		if o.f.Step != nil {
			step = *o.f.Step
		}
		slog.InfoContext(o.ctx, "credential write refused", "tenant", o.t.ID, "flow", o.f.ID, "flow_type", o.f.Type,
			"step", step, "err", "the flow did not authenticate the identity")
	}
	return ok, nil
}

// authenticatedFor tells if the flow authenticated the identity identityID (see
// mayWriteCredential).
func (o *op) authenticatedFor(identityID string) (bool, error) {
	switch {
	case identityID == "":
		return false, nil
	case identityID == o.created:
		return true, nil
	case flowKinds[o.f.Type].session:
		if o.d.SessionID == "" || identityID != o.d.IdentityID {
			return false, nil
		}
		s, err := o.q.GetSession(o.ctx, o.t.ID, o.d.SessionID)
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return s.IdentityID == identityID && s.Active(o.now), nil
	}
	return o.d.Auth.authenticatedAs(identityID), nil
}
