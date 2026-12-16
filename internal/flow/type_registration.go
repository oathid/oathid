package flow

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

// The registration flow: the identifier step with an optional name, the code step,
// then the identity, the session and the optional passkey_enroll step.
func init() {
	registerFlowKind(typeRegistration, flowKind{})
}

// startRegistration continues a registration after the correct code. It runs the
// before_registration hook one time, then:
//   - If the traits do not have a necessary trait of the schema, the profile step
//     comes before the identity (record 0032, item 28).
//   - If the person selected a password, the password_create step comes before the
//     identity.
//   - Else OathID makes the identity immediately.
//
// The flow keeps the traits of the hook until it makes the identity. Thus the hook
// gets one call for each registration.
func (o *op) startRegistration() error {
	schemaID, raw, source, ok, err := o.prepareRegistration()
	if err != nil || !ok {
		return err
	}
	waiting, err := o.awaitProfile(pendingRegistration, schemaID, raw)
	if err != nil {
		return err
	}
	if !waiting && !o.d.PasswordChosen {
		return o.createRegistration(schemaID, raw, source, "")
	}
	if !waiting {
		o.d.Profile = &profileState{Kind: pendingRegistration, SchemaID: schemaID, Traits: raw}
		next := stepPasswordCreate
		o.f.Step = &next
	}
	o.d.Profile.Source = source
	// After a sign-in link, the factor of the identity has the method magic_link.
	o.d.Profile.Link = o.linkUsed
	o.consumeCode()
	o.d.CodeVerified = true
	return nil
}

// register makes the identity of a registration after the new password of the
// password_create step. passwordHash is the hash of the password. The flow has the
// traits of startRegistration, with the values of the profile step.
func (o *op) register(passwordHash string) error {
	if p := o.d.Profile; p.pending() && p.Kind == pendingRegistration {
		traits := p.Result
		if len(traits) == 0 {
			traits = p.Traits
		}
		return o.createRegistration(p.SchemaID, traits, p.Source, passwordHash)
	}
	// A flow of an earlier release at the password_create step has no traits.
	schemaID, raw, source, ok, err := o.prepareRegistration()
	if err != nil || !ok {
		return err
	}
	return o.createRegistration(schemaID, raw, source, passwordHash)
}

// hookContext returns the context of the hooks of the flow.
func (o *op) hookContext() hooks.Context {
	return hooks.Context{FlowID: o.f.ID, FlowType: o.f.Type, ClientID: o.f.ClientID, IPAddress: o.ip, UserAgent: o.r.UserAgent()}
}

// prepareRegistration returns the identity schema and the traits of a registration,
// after the before_registration hook. source is the source of the identifiers from
// the traits. If ok is false, the response has the message of the refusal.
func (o *op) prepareRegistration() (schemaID string, raw json.RawMessage, source string, ok bool, err error) {
	typ := o.d.identifierType()
	// A different flow can take the identifier after the identifier step. An
	// unverified identifier that a hook or a connection added to a different
	// identity does not stop the registration (record 0032, item 12). The
	// registration flow also takes an unverified identifier of a different source
	// (proof.go). The registration of the sign_in flow does not.
	if idf, err := o.q.FindSignInIdentifier(o.ctx, o.t.ID, typ, o.d.Identifier); err == nil {
		takes := false
		if o.f.Type == typeRegistration {
			other, err := o.readIdentity(idf.IdentityID)
			if err != nil {
				return "", nil, "", false, err
			}
			if takes, err = o.registrationTakes(other, idf); err != nil {
				return "", nil, "", false, err
			}
		}
		if !takes {
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgRegistrationFailed)
			return "", nil, "", false, nil
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", nil, "", false, err
	}
	schemaID, trait, traits, err := o.registrationTraits()
	if err != nil {
		return "", nil, "", false, err
	}
	if trait == "" {
		// The Admin API refuses sms_code in a flow whose schema has no phone trait.
		// The schema of an earlier flow definition can still be such a schema.
		slog.WarnContext(o.ctx, "the identity schema has no identifier trait of the type", "tenant", o.t.ID, "schema", schemaID, "type", typ)
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgRegistrationFailed)
		return "", nil, "", false, nil
	}
	raw, err = json.Marshal(traits)
	if err != nil {
		return "", nil, "", false, err
	}
	raw, source, ok, err = o.beforeRegistration(schemaID, raw, trait, typ, o.d.Identifier, store.IdentifierSourcePerson, o.hookContext())
	if err != nil || !ok {
		return "", nil, "", false, err
	}
	return schemaID, raw, source, true, nil
}

// createRegistration makes the identity of a registration with the traits raw of
// the schema. source is the source of the identifiers from the traits. passwordHash
// is the hash of the new password of the identity, or an empty string.
func (o *op) createRegistration(schemaID string, raw json.RawMessage, source, passwordHash string) error {
	typ := o.d.identifierType()
	// The person proved only the identifier of the flow (the email address or the
	// phone number) with the code. An identifier that the hook adds stays unverified,
	// with the source "hook". An unverified identifier of the same value on a
	// different identity goes away first (identity.RemoveUnproved). The savepoint
	// keeps that identifier if the identity cannot be made.
	proved := identity.IdentifierRef{Type: typ, Value: o.d.Identifier}
	var ident *store.Identity
	err := o.q.Savepoint(o.ctx, func(q *store.Q) error {
		owned, err := o.takesAtProof(q, typ, o.d.Identifier)
		if err != nil {
			return err
		}
		if _, err := identity.RemoveUnproved(o.ctx, q, o.t.ID, typ, o.d.Identifier, o.f.ID, owned); err != nil {
			return err
		}
		ident, err = identity.Create(o.ctx, q, o.t.ID, identity.CreateParams{
			SchemaID: schemaID, Traits: raw, Verified: []identity.IdentifierRef{proved},
			Source: source, Sources: map[identity.IdentifierRef]string{proved: store.IdentifierSourcePerson},
		})
		return err
	})
	if err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgRegistrationFailed)
			return nil
		}
		return err
	}
	o.consumeCode()
	o.created = ident.ID
	o.d.IdentityID, o.d.Registered, o.d.Registration = ident.ID, true, false
	if passwordHash != "" {
		if err := o.addPassword(passwordHash); err != nil {
			return err
		}
	}
	// The factor of a registration after the profile step has the method of the
	// proof in the state of the step (codeMethod). Thus the reset of the state comes
	// after the factor.
	o.addCodeFactor()
	if o.d.Profile.pending() {
		// The identity has the traits and the values of the profile step. The flow
		// keeps no copy.
		o.d.Profile = &profileState{Done: true}
	}
	if o.e.d.Hooks != nil {
		traits, hctx := ident.Traits, o.hookContext()
		o.after = append(o.after, func() { o.e.d.Hooks.AfterRegistration(o.t, ident.ID, traits, hctx) })
	}
	if err := o.authenticate(ident.ID); err != nil {
		return err
	}
	if o.d.Def.PasskeyEnrollment == "offer" && o.d.has(methodPasskey) {
		if err := o.e.beginRegistration(o.t, o.d, nil); err != nil {
			slog.WarnContext(o.ctx, "passkey enrollment not available", "tenant", o.t.ID, "err", err)
		} else {
			next := stepPasskeyEnroll
			o.f.Step = &next
			return nil
		}
	}
	return o.complete()
}

// identifierTrait returns the name of the trait of the schema that holds an
// identifier of the type typ. The default schema has the email trait "email". It
// returns an empty string if the schema has no such trait.
func (o *op) identifierTrait(schemaID, typ string) (string, error) {
	sch, err := o.q.GetSchema(o.ctx, o.t.ID, schemaID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	trait := ""
	// Without the schema, identity.Create gives the error of the missing schema.
	if err == nil {
		// A schema that OathID cannot read gives no trait.
		trait, _ = identity.IdentifierTrait(sch, typ)
	}
	if trait == "" && typ == identity.TypeEmail {
		trait = "email"
	}
	return trait, nil
}

// sameIdentifier tells if the value v is the identifier want of the type typ after
// the normalization. An empty want agrees only with an empty v.
func sameIdentifier(typ, v, want string) bool {
	if want == "" {
		return v == ""
	}
	var norm string
	var err error
	if typ == identity.TypePhone {
		norm, err = identity.NormalizePhone(v)
	} else {
		norm, err = identity.NormalizeEmail(v)
	}
	return err == nil && norm == want
}

// beforeRegistration runs the hook before_registration for the traits raw of a new
// identity. The hook can change the traits, but not the identifier of the type typ
// in the trait trait: keep is its normalized value, or an empty string if the
// traits have no such identifier. It returns the traits and the source of their
// identifiers: source, or store.IdentifierSourceHook if the hook changed the
// traits. If ok is false, the registration stops, and the step has the message.
func (o *op) beforeRegistration(schemaID string, raw json.RawMessage, trait, typ, keep, source string,
	hctx hooks.Context) (json.RawMessage, string, bool, error) {
	if o.e.d.Hooks == nil {
		return raw, source, true, nil
	}
	changed, err := o.e.d.Hooks.BeforeRegistration(o.ctx, o.t, schemaID, raw, hctx)
	var denied *hooks.ErrDenied
	if errors.As(err, &denied) {
		o.status = http.StatusBadRequest
		text := denied.Message.Text
		if text == "" {
			text = "The registration is not permitted."
		}
		o.fb.step = append(o.fb.step, message{Key: denied.Message.Key, Text: text, Type: "error"})
		return nil, "", false, nil
	}
	if err != nil {
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgRegistrationFailed)
		return nil, "", false, nil
	}
	if changed == nil {
		return raw, source, true, nil
	}
	// The hook cannot change the identifier.
	var got map[string]any
	if json.Unmarshal(changed, &got) != nil {
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgRegistrationFailed)
		return nil, "", false, nil
	}
	v, _ := got[trait].(string)
	if !sameIdentifier(typ, v, keep) {
		slog.WarnContext(o.ctx, "before_registration hook changed the identifier", "tenant", o.t.ID, "type", typ)
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgRegistrationFailed)
		return nil, "", false, nil
	}
	return changed, store.IdentifierSourceHook, true, nil
}
