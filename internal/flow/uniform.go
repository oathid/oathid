package flow

import (
	"errors"

	"github.com/oathid/oathid/internal/store"
)

// The sign-in form uniform (issue #41). The tenant value sign_in_form selects it. The
// sign_in and registration flows give the same status, body and time for a known and
// an unknown identifier:
//
//   - The sign_in flow does not register. An unknown identifier gets the same code
//     step or password step. Each code and each password is incorrect for it.
//   - The registration flow sends the email account_exists to the known address of
//     an active identity in place of a code. It shows the same code step. No code
//     is correct.
//   - Each code request writes one outbox entry and renders one email template. If
//     the flow must not send an email, it writes a decoy entry (events.SendDecoy).
//   - A known and an unknown identifier do the same reads (readIdentity). Each
//     password submit does a check of one hash.
//
// The rate limits and the risk engine apply as with the form combined. They use the
// identifier, known or unknown.

// uniform tells if the flow uses the sign-in form uniform: the tenant value, in the
// sign_in and registration flows.
func (o *op) uniform() bool {
	return o.t.Settings.UniformSignIn() && (o.f.Type == typeSignIn || o.f.Type == typeRegistration)
}

// readIdentity returns the identity, or nil if it does not exist. For an unknown
// identity, it does the same reads as for a known identity: GetIdentity reads the
// identifiers only for a known identity. Thus a known and an unknown identifier do
// the same database work.
func (o *op) readIdentity(identityID string) (*store.Identity, error) {
	ident, err := o.q.GetIdentity(o.ctx, o.t.ID, identityID)
	if errors.Is(err, store.ErrNotFound) {
		_, err = o.q.ListIdentifiers(o.ctx, o.t.ID, identityID)
		return nil, err
	}
	return ident, err
}
