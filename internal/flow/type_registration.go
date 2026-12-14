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

// register makes the identity of a registration after a correct code. passwordHash is
// the hash of the new password of the identity, or an empty string.
func (o *op) register(passwordHash string) error {
	// A different flow can take the identifier after the identifier step.
	if _, err := o.q.FindIdentifier(o.ctx, o.t.ID, "email", o.d.Identifier); err == nil {
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgRegistrationFailed)
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	traits := map[string]any{"email": o.d.Identifier}
	if o.d.Name != "" {
		traits["name"] = o.d.Name
	}
	raw, err := json.Marshal(traits)
	if err != nil {
		return err
	}
	schemaID := o.d.Def.SchemaID
	if schemaID == "" {
		schemaID = store.DefaultSchemaID
	}
	hctx := hooks.Context{
		FlowID: o.f.ID, FlowType: o.f.Type, ClientID: o.f.ClientID, IPAddress: o.ip, UserAgent: o.r.UserAgent(),
	}
	if o.e.d.Hooks != nil {
		changed, err := o.e.d.Hooks.BeforeRegistration(o.ctx, o.t, schemaID, raw, hctx)
		var denied *hooks.ErrDenied
		if errors.As(err, &denied) {
			o.status = http.StatusBadRequest
			text := denied.Message.Text
			if text == "" {
				text = "The registration is not permitted."
			}
			o.fb.step = append(o.fb.step, message{Key: denied.Message.Key, Text: text, Type: "error"})
			return nil
		}
		if err != nil {
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgRegistrationFailed)
			return nil
		}
		if changed != nil {
			// The hook cannot change the verified email address.
			var got map[string]any
			if json.Unmarshal(changed, &got) != nil {
				o.status = http.StatusBadRequest
				o.fb.step = append(o.fb.step, msgRegistrationFailed)
				return nil
			}
			email, _ := got["email"].(string)
			if norm, err := identity.NormalizeEmail(email); err != nil || norm != o.d.Identifier {
				slog.WarnContext(o.ctx, "before_registration hook changed the email address", "tenant", o.t.ID)
				o.status = http.StatusBadRequest
				o.fb.step = append(o.fb.step, msgRegistrationFailed)
				return nil
			}
			raw = changed
		}
	}
	// The person proved only the email address of the flow with the code. An
	// identifier that the hook adds stays unverified.
	ident, err := identity.Create(o.ctx, o.q, o.t.ID, identity.CreateParams{
		SchemaID: schemaID, Traits: raw, Verified: []identity.IdentifierRef{{Type: "email", Value: o.d.Identifier}},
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
	o.d.IdentityID, o.d.Registered, o.d.Registration = ident.ID, true, false
	if passwordHash != "" {
		if err := o.addPassword(passwordHash); err != nil {
			return err
		}
	}
	o.addFactor(methodEmailCode, []string{"otp"}, false)
	if o.e.d.Hooks != nil {
		traits := ident.Traits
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
