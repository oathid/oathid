package flow

import (
	"errors"

	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// The proof of an unverified identifier.
//
// An import, an operator (the Admin API) and the hook migrate_credential can give an
// identity an unverified identifier. A row from before migration 0009 can also be
// an unverified identifier of unknown source. The sign-in finds such an identifier
// (store.Identifier.Owned). But it can be the address of a different person than
// the holder of a credential of the identity. Thus these rules apply:
//
//  1. A correct code to such an identifier alone signs in only if the identity has
//     no credential and no verified identifier (invited). A link to an account at a
//     provider is also a credential. The code can be an email code, an SMS code or
//     a sign-in link. Such an identity is an invitation: an
//     operator or an import made it for the person of the address. The code then
//     proves the identifier.
//  2. Else the flow keeps the proof (flowData.HeldProof). It shows the step
//     second_factor for the factors of the identity, as for a sign-in without the
//     code. Thus the step first offers only the first factors (firstFactors), and
//     the second factors after them.
//     The factors are a password, a passkey, a security key, an authenticator app,
//     a recovery code, or an email code to a verified email address. The code to
//     the unverified identifier is not a factor. When the factors are sufficient,
//     the code proves the identifier (proveHeld). The session gets the level of the
//     factors.
//  3. The email code of a choice step goes only to a verified email address of the
//     identity (useFactorEmail). Thus a code to an unverified address is never a
//     second factor or a step-up factor.
//  4. The verification flow makes no session and has no step for a factor. It
//     sends a code to such an identifier only for an invited identity, or for a
//     request with an active session of the identity (verificationProves). Only
//     then the code proves the identifier.
//  5. The registration flow takes such an identifier from an active identity that
//     is not invited (registrationTakes). For the registration, the identifier is
//     unknown. The new identity gets it (takesAtProof, identity.RemoveUnproved).
//     The sign-in link of such a registration does not move the flow to a
//     different browser (linkTakes). The sign_in flow does not register with it.
//
// The recovery flow sends an email code only to a verified address (verifiedOnly).
//
// codeAccepted reads the credentials of rule 1 after the row lock of the identity.
// Each path of a flow that adds a credential holds the same lock. The change of the
// email address also holds it. Thus the decision of rule 1 and a new credential do
// not overlap.

// heldProof is a correct code to an unverified identifier of the identity of the
// flow. The code proves the identifier after the factors of the identity (proof.go).
type heldProof struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// invited tells if the identity has no credential and no verified identifier. creds
// are the credentials of the identity.
func invited(ident *store.Identity, creds []*store.Credential) bool {
	if len(creds) > 0 {
		return false
	}
	for _, idf := range ident.Identifiers {
		if idf.Verified {
			return false
		}
	}
	return true
}

// identifierOfIdentity returns the identifier (typ, value) of the identity, or nil.
func identifierOfIdentity(ident *store.Identity, typ, value string) *store.Identifier {
	for i := range ident.Identifiers {
		if ident.Identifiers[i].Type == typ && ident.Identifiers[i].Value == value {
			return &ident.Identifiers[i]
		}
	}
	return nil
}

// proofAlone tells if a correct code to the identifier idf of the identity ident
// alone proves the identifier and is a factor. That is true if idf has the verified
// state, or if the identity is invited (rule 1).
func (o *op) proofAlone(ident *store.Identity, idf *store.Identifier) (bool, error) {
	if idf.Verified {
		return true, nil
	}
	creds, err := o.q.ListCredentials(o.ctx, o.t.ID, ident.ID)
	if err != nil {
		return false, err
	}
	return invited(ident, creds), nil
}

// requestSessionOf tells if the request has an active session of the identity. In
// native mode, only the bearer access token gives the session of a request.
func (o *op) requestSessionOf(identityID string) (bool, error) {
	s, err := o.e.flowSession(o.r, o.t, o.f.Mode)
	if errors.Is(err, session.ErrNoSession) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return s.IdentityID == identityID, nil
}

// verificationProves tells if a code of the verification flow to the identifier idf
// of the identity ident proves the identifier (rule 4).
func (o *op) verificationProves(ident *store.Identity, idf *store.Identifier) (bool, error) {
	if ok, err := o.proofAlone(ident, idf); ok || err != nil {
		return ok, err
	}
	return o.requestSessionOf(ident.ID)
}

// registrationTakes tells if the registration flow takes the identifier idf from
// the identity ident (rule 5). That is true if idf is unverified, and if the
// identity is active and not invited. A disabled identity keeps its identifiers. registrationTakes reads the
// credentials also for an unknown identifier (ident is nil). Thus a known and an
// unknown identifier do the same reads (uniform.go).
func (o *op) registrationTakes(ident *store.Identity, idf *store.Identifier) (bool, error) {
	identityID := ""
	if ident != nil {
		identityID = ident.ID
	}
	creds, err := o.q.ListCredentials(o.ctx, o.t.ID, identityID)
	if err != nil || ident == nil || idf == nil || idf.Verified || ident.State != "active" {
		return false, err
	}
	return !invited(ident, creds), nil
}

// takesAtProof tells if the registration takes the identifier (typ, value) from a
// different identity at this time (rule 5). It locks the row of that identity before
// it reads the credentials. Only the registration flow takes such an identifier.
func (o *op) takesAtProof(q *store.Q, typ, value string) (bool, error) {
	if o.f.Type != typeRegistration {
		return false, nil
	}
	idf, err := q.FindSignInIdentifier(o.ctx, o.t.ID, typ, value)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil || idf.Verified {
		return false, err
	}
	other, err := q.GetIdentityForUpdate(o.ctx, o.t.ID, idf.IdentityID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	creds, err := q.ListCredentials(o.ctx, o.t.ID, other.ID)
	if err != nil {
		return false, err
	}
	return other.State == "active" && !invited(other, creds), nil
}

// linkTakes tells if the sign-in link of the flow is the proof of a registration
// that takes the identifier from a different identity (rule 5). Such a link does
// not move the flow to a different browser. Else the owner of the address
// can lose the earlier identity with one click on a link that a different person
// asked for.
func (o *op) linkTakes() (bool, error) {
	if o.f.Type != typeRegistration || !o.d.Registration {
		return false, nil
	}
	idf, err := o.q.FindSignInIdentifier(o.ctx, o.t.ID, o.d.identifierType(), o.d.Identifier)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil && !idf.Verified, err
}

// holdProof keeps the proof of the correct code to the unverified identifier idf.
// Then the flow continues with the factors of the identity (rule 2).
func (o *op) holdProof(idf *store.Identifier) error {
	o.consumeCode()
	o.d.HeldProof = &heldProof{Type: idf.Type, Value: idf.Value}
	return o.factorDone()
}

// proveHeld proves the identifier of the held proof after the factors of the
// identity are sufficient (rule 2). If the identifier left the identity, the
// sign-in continues without the proof.
func (o *op) proveHeld() error {
	p := o.d.HeldProof
	if p == nil {
		return nil
	}
	o.d.HeldProof, o.dirty = nil, true
	err := o.q.SetIdentifierVerified(o.ctx, o.t.ID, o.d.IdentityID, p.Type, p.Value, o.now)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}
