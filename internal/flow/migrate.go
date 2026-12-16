package flow

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/store"
)

// The migrate_credential hook (issue #43). A tenant with the hook moves the accounts
// of an earlier store into OathID. The move occurs at the first sign-in of each
// account with a password:
//
//   - In the sign_in flow, an unknown identifier (an email address or a phone
//     number) with the password method gets the password step. This applies to the
//     two sign-in forms. An unverified identifier from a hook or a connection is
//     unknown, as for each sign-in (record 0032, item 12).
//   - At the submit of the password, the risk engine evaluates the submit first.
//     Then the hook gets the identifier and the password, if the identifier is not
//     in the store. A hook with the module directory does the check with a bind to
//     the directory module of the tenant, with the same results (hooks package). The call occurs before the transaction of the submit. Thus no
//     transaction and no lock of a row waits for the hook.
//   - migrate: OathID makes the identity from the traits of the result, with an
//     Argon2id hash of the password. Then the sign-in continues, and the
//     after_registration hook gets the identity. The identifier of the request gets
//     the source import. It gets the verified state only if the result gives it that
//     state. The other identifiers get the source hook and stay unverified (migrate).
//   - reject: as an incorrect password. It counts for the risk engine.
//   - not_found: with the form combined and registration, the flow continues as a
//     registration (the code step, then the password_create step). Else, as an
//     incorrect password.
//   - A failure of the hook with fail_open: as not_found. With fail_closed: the step
//     message error.sign_in_unavailable. The flow stays at the password step.
//
// No password and no value of the result goes into a log, a metric, an audit event,
// an error or the flow data.

// msgSignInUnavailable is the step message after a failure of a fail_closed hook.
var msgSignInUnavailable = message{Key: "error.sign_in_unavailable", Text: "You cannot sign in at this time. Try again later.", Type: "error"}

// migrateCall is the result of the migrate_credential call of a submit, for the
// identifier of the flow (its type and its value).
type migrateCall struct {
	typ, identifier string
	res             hooks.MigrateResult
	err             error
}

// migrateConfigured tells if the tenant has a migrate_credential hook: a URL, or the
// module directory (record 0032, item 71).
func (e *Engine) migrateConfigured(t *store.Tenant) bool {
	return t.Settings.Hooks.MigrateCredential.Configured() && e.d.Hooks != nil
}

// migrateHook tells if the flow calls the migrate_credential hook for an unknown
// identifier: the sign_in flow of a tenant with the hook.
func (o *op) migrateHook() bool { return o.f.Type == typeSignIn && o.e.migrateConfigured(o.t) }

// migrateBefore calls the migrate_credential hook for the password submit of an
// unknown identifier. It runs after the risk engine evaluated the submit, and before
// the transaction of the submit. A block of the source that started after the
// evaluation gives the rate_limited problem, without a hook call. migrateBefore
// returns nil if the submit does not call the hook.
func (e *Engine) migrateBefore(ctx context.Context, r *http.Request, t *store.Tenant, f *store.Flow, d *flowData,
	values map[string]json.RawMessage, ip, deviceID string) (*migrateCall, error) {
	action, _ := str(values, "action")
	pw, hasPassword := str(values, "password")
	if f.Type != typeSignIn || f.Step == nil || *f.Step != stepPassword || d.IdentityID != "" || d.Identifier == "" ||
		!hasPassword || (action != "" && action != "submit") || !e.migrateConfigured(t) {
		return nil, nil
	}
	// An unverified identifier from a hook or a connection is unknown, as in the
	// identifier step (lookupIdentity).
	q, typ := e.d.Store.Q(), d.identifierType()
	if _, err := q.FindSignInIdentifier(ctx, t.ID, typ, d.Identifier); err == nil {
		return nil, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	in := risk.Input{Operation: risk.OpFlowSubmit, IP: ip, Identifier: d.Identifier, FlowID: f.ID, DeviceID: deviceID, PasswordSubmit: true}
	if until, err := e.d.Risk.PasswordBlocked(ctx, q, t, in); err != nil || until != nil {
		if until != nil {
			return nil, rateLimitedUntil(until, e.now())
		}
		return nil, err
	}
	res, err := e.d.Hooks.MigrateCredential(ctx, t, hooks.MigrateRequest{
		IdentifierType: typ, IdentifierValue: d.Identifier, Password: pw,
		Context: hooks.Context{FlowID: f.ID, FlowType: f.Type, ClientID: f.ClientID, IPAddress: ip, UserAgent: r.UserAgent()},
	})
	return &migrateCall{typ: typ, identifier: d.Identifier, res: res, err: err}, nil
}

// migrateCredential uses the migrate_credential call of the submit for the password
// of an unknown identifier. done tells that the submit has its result. Else the check
// of the password continues. It uses the identity of the identifier if a different
// flow added the identifier to the store. Else it continues as for an unknown
// identifier.
func (o *op) migrateCredential(pw string) (done bool, err error) {
	// A different flow can add the identifier after the identifier step, also
	// during the hook call.
	if found, err := o.useStoredIdentity(); found || err != nil {
		return false, err
	}
	c := o.mig
	if c == nil || c.typ != o.d.identifierType() || c.identifier != o.d.Identifier {
		return false, nil
	}
	res, err := c.res, c.err
	if err == nil && res.Action == hooks.MigrateAction {
		out, cause, merr := o.migrate(pw, res)
		switch {
		case merr != nil:
			return false, merr
		case out == migrateDone:
			return true, nil
		case out == migrateStored:
			return false, nil
		case out == migrateNotFound:
			res = hooks.MigrateResult{Action: hooks.NotFoundAction}
		default:
			// OathID cannot make the identity of the result: that is a failure of the
			// hook. The log line has no value of the result.
			slog.WarnContext(o.ctx, "migrate_credential result not used: "+cause, "tenant", o.t.ID, "flow", o.f.ID)
			res, err = hooks.MigrateFailure(o.t)
		}
	}
	if errors.Is(err, hooks.ErrFailed) {
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgSignInUnavailable)
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if res.Action == hooks.NotFoundAction && o.d.Def.RegistrationEnabled && !o.uniform() {
		// The registration: the code to the new address, then the password_create
		// step.
		o.d.PasswordChosen = true
		return true, o.identifier(o.d.Identifier, "")
	}
	return false, nil
}

// useStoredIdentity looks for the identifier of the flow in the store, as the
// identifier step does: an unverified identifier from a hook or a connection is
// unknown. found tells that the identifier is in the store. If its identity is
// active, the check of the password uses that identity.
func (o *op) useStoredIdentity() (found bool, err error) {
	idf, err := o.q.FindSignInIdentifier(o.ctx, o.t.ID, o.d.identifierType(), o.d.Identifier)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	ident, err := o.readIdentity(idf.IdentityID)
	if err != nil {
		return true, err
	}
	if ident != nil && ident.State == "active" {
		o.d.IdentityID = ident.ID
		o.dirty = true
	}
	return true, nil
}

// migrateOutcome is the outcome of migrate.
type migrateOutcome int

const (
	// migrateUnusable: OathID cannot use the result. That is a failure of the hook.
	// It is the zero value, thus the outcome of an error is never migrateDone.
	migrateUnusable migrateOutcome = iota
	// migrateDone: OathID made the identity, and the sign-in continues.
	migrateDone
	// migrateStored: a different flow added the identifier during the call. The
	// check of the password uses that identity.
	migrateStored
	// migrateNotFound: OathID uses the result as the action not_found.
	migrateNotFound
)

// migrate makes the identity of a migrate result with an Argon2id hash of the
// password, and continues the sign-in. The identity is an account of the earlier
// store (record 0032, item 12):
//
//   - The identifier of the request gets the source import. It gets the verified
//     state only if the result gives it that state.
//   - Each other identifier of the traits gets the source hook, and stays
//     unverified. It gives no sign-in, and a person who proves it takes it.
//
// A different identity can have the identifier of the request as an unverified
// identifier from a hook or a connection. If the result gives the verified state to
// the identifier, OathID removes it from that identity first, in the savepoint of the
// new identity, as a registration does. Else migrate gives migrateNotFound.
//
// For migrateUnusable, migrate returns the cause and changes nothing. A new identity
// gets the after_registration hook, as a registration does.
func (o *op) migrate(pw string, res hooks.MigrateResult) (migrateOutcome, string, error) {
	schemaID := o.d.Def.SchemaID
	if schemaID == "" {
		schemaID = store.DefaultSchemaID
	}
	sch, err := o.q.GetSchema(o.ctx, o.t.ID, schemaID)
	if err != nil {
		return migrateUnusable, "", err
	}
	requested := identity.IdentifierRef{Type: o.d.identifierType(), Value: o.d.Identifier}
	p := identity.CreateParams{Traits: res.Traits, Source: store.IdentifierSourceHook,
		Sources: map[identity.IdentifierRef]string{requested: store.IdentifierSourceImport}}
	if res.Verified {
		p.Verified = []identity.IdentifierRef{requested}
	}
	var he *httpx.Error
	ident, err := identity.Prepare(sch, p)
	if errors.As(err, &he) {
		return migrateUnusable, "the identity schema does not accept the traits", nil
	}
	if err != nil {
		return migrateUnusable, "", err
	}
	// The identity schema makes the identifiers from the traits. Each identifier of
	// the result must be an identifier of the traits, and the identifier of the
	// request is one of them.
	ofTraits := map[identity.IdentifierRef]bool{}
	for _, idf := range ident.Identifiers {
		ofTraits[identity.IdentifierRef{Type: idf.Type, Value: idf.Value}] = true
	}
	if !ofTraits[requested] {
		return migrateUnusable, "the traits do not contain the identifier of the request", nil
	}
	for _, idf := range res.Identifiers {
		if !ofTraits[normalizedRef(idf.Type, idf.Value)] {
			return migrateUnusable, "an identifier of the result is not an identifier of the traits", nil
		}
	}
	// The identifier of the request is not a sign-in identifier (useStoredIdentity).
	// Thus a different identity has it only as an unverified identifier from a hook
	// or a connection.
	requestTaken := false
	for _, idf := range ident.Identifiers {
		_, err := o.q.FindIdentifier(o.ctx, o.t.ID, idf.Type, idf.Value)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return migrateUnusable, "", err
		}
		if (identity.IdentifierRef{Type: idf.Type, Value: idf.Value}) != requested {
			return migrateUnusable, "an identifier of the result belongs to a different identity", nil
		}
		requestTaken = true
	}
	if requestTaken && !res.Verified {
		return migrateNotFound, "", nil
	}
	hash, err := password.Hash(o.ctx, pw)
	if err != nil {
		return migrateUnusable, "", err
	}
	err = o.q.Savepoint(o.ctx, func(q *store.Q) error {
		if res.Verified {
			if _, err := identity.RemoveUnproved(o.ctx, q, o.t.ID, requested.Type, requested.Value, o.f.ID, false); err != nil {
				return err
			}
		}
		return identity.Insert(o.ctx, q, ident, map[string]any{"flow_id": o.f.ID, "hook": hooks.MigrateCredentialHook})
	})
	if errors.As(err, &he) && he.Code == httpx.ErrIdentifierTaken {
		// A different transaction added an identifier after the check, for example
		// the same migration in a different flow.
		found, err := o.useStoredIdentity()
		if err != nil {
			return migrateUnusable, "", err
		}
		if found {
			return migrateStored, "", nil
		}
		return migrateUnusable, "an identifier of the result belongs to a different identity", nil
	}
	if err != nil {
		return migrateUnusable, "", err
	}
	o.created = ident.ID
	o.d.IdentityID, o.d.Registered = ident.ID, true
	if err := o.addPassword(hash); err != nil {
		return migrateUnusable, "", err
	}
	if o.e.d.Hooks != nil {
		traits := ident.Traits
		hctx := hooks.Context{FlowID: o.f.ID, FlowType: o.f.Type, ClientID: o.f.ClientID, IPAddress: o.ip, UserAgent: o.r.UserAgent()}
		o.after = append(o.after, func() { o.e.d.Hooks.AfterRegistration(o.t, ident.ID, traits, hctx) })
	}
	o.addFactor(methodPassword, []string{"pwd"}, false)
	return migrateDone, "", o.factorDone()
}

// normalizedRef returns the reference of an identifier of a migrate result, with the
// normalized value. A value that is not valid stays as it is: then it agrees with no
// identifier of the traits.
func normalizedRef(typ, value string) identity.IdentifierRef {
	v, err := identity.NormalizeEmail(value)
	if typ == identity.TypePhone {
		v, err = identity.NormalizePhone(value)
	}
	if err != nil {
		v = value
	}
	return identity.IdentifierRef{Type: typ, Value: v}
}
