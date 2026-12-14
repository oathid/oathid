package flow

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// The settings flow: the person changes the credentials of the current session's
// identity. It starts only with the current session and belongs to it. A change of a
// credential needs a recent authentication (record 0023): if the last authentication
// of the session is older than the maximum age of the tenant, the flow keeps the
// change, goes to the step_up step, and applies the change after the authentication.
func init() {
	registerFlowKind(typeSettings, flowKind{
		prepare:       prepareSettings,
		result:        settingsResult,
		session:       true,
		firstStep:     stepSettings,
		choiceStep:    stepStepUp,
		satisfied:     settingsSatisfied,
		authenticated: settingsReauthenticated,
		cancel:        settingsCancel,
	})
}

// prepareSettings adds the options of a new passkey to a new flow.
func prepareSettings(ctx context.Context, e *Engine, t *store.Tenant, d *flowData) {
	creds, err := e.d.Store.Q().ListCredentials(ctx, t.ID, d.IdentityID)
	if err != nil {
		slog.WarnContext(ctx, "passkey options not available", "tenant", t.ID, "err", err)
		return
	}
	if err := e.beginSettingsRegistration(t, d, creds); err != nil {
		slog.WarnContext(ctx, "passkey options not available", "tenant", t.ID, "err", err)
	}
}

// beginSettingsRegistration makes the options of a new passkey. The options exclude
// the WebAuthn credentials of the identity.
func (e *Engine) beginSettingsRegistration(t *store.Tenant, d *flowData, creds []*store.Credential) error {
	var wcs []webauthn.Credential
	for _, c := range creds {
		if !isWebAuthn(c.Type) {
			continue
		}
		var wc webauthn.Credential
		if err := json.Unmarshal(c.Data, &wc); err != nil {
			return err
		}
		wcs = append(wcs, wc)
	}
	// Each set of options has its own error: a failure of one does not hide the
	// other.
	var errs []error
	if d.has(methodSecurityKey) {
		if err := e.beginSecurityKeyRegistration(t, d, wcs); err != nil {
			d.SecurityKeyCreate, d.SecurityKeyCreateOptions = nil, nil
			errs = append(errs, err)
		}
	}
	if d.has(methodPasskey) {
		if err := e.beginRegistration(t, d, wcs); err != nil {
			d.PasskeyCreate, d.PasskeyCreateOptions = nil, nil
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// settingsResult returns the result of a completed settings flow: a redirect to the
// return_to value, in the two modes. After the deletion of the account, the result
// is signed_out with the return_to value.
func settingsResult(o *op) (any, error) {
	if o.signedOut {
		return map[string]any{"type": "signed_out", "redirect_to": o.f.ReturnTo}, nil
	}
	return map[string]any{"type": "redirect", "redirect_to": o.f.ReturnTo}, nil
}

// settingsSatisfied is the rule of the step_up step of the settings flow. If the
// identity has a second factor, the email code alone is not sufficient: the person
// must use a different method. Thus a person with access to the email account only
// cannot change the second factors.
func settingsSatisfied(o *op, m *identityMethods) bool {
	if !m.mfa() {
		return o.d.Auth.authenticated()
	}
	for _, f := range o.d.Auth.Factors {
		if f.Method != methodEmailCode {
			return true
		}
	}
	return false
}

// settingsReauthenticated records the new authentication in the session and applies
// the pending change.
func settingsReauthenticated(o *op) error {
	s, err := o.q.GetSessionForUpdate(o.ctx, o.t.ID, o.d.SessionID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if s == nil || !s.Active(o.now) {
		return httpx.E(httpx.ErrUnauthenticated, "")
	}
	methods := append([]string{}, s.Methods...)
	for _, m := range o.d.Auth.methods() {
		methods = appendNew(methods, m)
	}
	amr := append([]string{}, s.AMR...)
	for _, v := range o.d.Auth.amr() {
		amr = appendNew(amr, v)
	}
	// Only the factors of this authentication can raise the level: the earlier
	// factors of the session can be old.
	acr := o.d.Auth.acr()
	if s.ACR == session.AAL2 {
		acr = session.AAL2
	}
	if err := o.e.d.Sessions.Reauthenticate(o.ctx, o.q, o.t, s, amr, acr, methods); err != nil {
		return err
	}
	o.d.Auth.Factors = nil
	pending := o.d.Pending
	o.d.Pending = nil
	o.dirty = true
	if len(pending) == 0 {
		return o.toSettings(nil)
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(pending, &values); err != nil {
		return err
	}
	// The pending change can be not valid at this time, for example if a
	// different flow removed the credential. Then the flow keeps the new
	// authentication and returns to the settings step.
	err = applySettings(o, values)
	var he *httpx.Error
	if errors.As(err, &he) && he.Code == httpx.ErrValidationFailed {
		return o.toSettings(nil)
	}
	return err
}

// settingsCancel drops the pending change and returns to the settings step.
func settingsCancel(o *op) error {
	o.d.Pending, o.d.TOTPEnroll = nil, nil
	o.d.Auth.Factors = nil
	return o.toSettings(nil)
}

// toSettings returns to the settings step with new passkey options and the message
// msg, if msg is not nil.
func (o *op) toSettings(msg *message) error {
	creds, err := o.q.ListCredentials(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil {
		return err
	}
	o.d.PasskeyGet, o.d.PasskeyGetOptions, o.d.Offer, o.d.MFA = nil, nil, nil, false
	if err := o.e.beginSettingsRegistration(o.t, o.d, creds); err != nil {
		slog.WarnContext(o.ctx, "passkey options not available", "tenant", o.t.ID, "err", err)
	}
	next := stepSettings
	o.f.Step = &next
	o.dirty = true
	if msg != nil {
		o.fb.step = append(o.fb.step, *msg)
	}
	return nil
}

// recentAuthentication tells if the last authentication of the session of the flow
// is not older than the maximum age of the tenant. Each change of a credential calls
// it before the change, thus a different rule can replace it at this one place.
func (o *op) recentAuthentication() (bool, error) {
	s, err := o.q.GetSession(o.ctx, o.t.ID, o.d.SessionID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	if s == nil || !s.Active(o.now) {
		return false, httpx.E(httpx.ErrUnauthenticated, "")
	}
	return o.now.Sub(s.AuthenticatedAt) <= o.t.Settings.ReauthenticationMaxAge(), nil
}

// requireRecentAuthentication applies the change of values now if the
// authentication of the session is recent. Else it keeps the values as the pending
// change and goes to the step_up step.
func (o *op) requireRecentAuthentication(values map[string]json.RawMessage) error {
	recent, err := o.recentAuthentication()
	if err != nil {
		return err
	}
	if recent {
		return applySettings(o, values)
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return err
	}
	o.d.Pending = raw
	// Each step-up has its own code attempts and resends. The resend interval
	// stays.
	o.d.Auth.Factors = nil
	o.d.Attempts, o.d.Resends = 0, 0
	m, err := o.loadMethods()
	if err != nil {
		return err
	}
	return o.enterChoice(stepStepUp, m)
}
