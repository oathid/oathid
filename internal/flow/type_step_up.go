package flow

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// The step_up flow (RFC 9470): the person adds an authentication method to the
// current session, for example for a higher acr value. It starts only with the
// current session and belongs to it. The first step is the step_up step, with the
// methods that can give the target ACR value of the flow. The flow uses the
// methods of the sign_in definition: a step-up cannot use a method that the sign-in
// does not permit. The person must always complete at least one new factor. Only
// the new factors can give the target. After the authentication, the session gets the
// new authentication time. It also gets the methods, the AMR values and the ACR
// value of the new factors. The result is the default result of a sign-in. It is a
// redirect for the authorize endpoint, the session in browser mode, or an
// authorization code in native mode.
func init() {
	registerFlowKind(typeStepUp, flowKind{
		start:         startStepUp,
		session:       true,
		code:          true,
		firstStep:     stepStepUp,
		choiceStep:    stepStepUp,
		satisfied:     stepUpSatisfied,
		authenticated: stepUpAuthenticated,
		cancel:        (*op).cancelChoice,
	})
}

// StartStepUpFlow starts a browser step_up flow for the authorize endpoint. The flow
// belongs to the session s. Its target ACR value is the first known value of the
// acr_values parameter of returnTo. It sets the flow cookie on w. At the end of the
// flow, the result is a redirect to returnTo. It returns the flow ID.
func (e *Engine) StartStepUpFlow(w http.ResponseWriter, r *http.Request, t *store.Tenant, c *store.Client, s *store.Session, returnTo string) (string, error) {
	ctx := r.Context()
	ident, err := e.d.Store.Q().GetIdentity(ctx, t.ID, s.IdentityID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && ident.State != "active") {
		return "", httpx.E(httpx.ErrUnauthenticated, "")
	}
	if err != nil {
		return "", err
	}
	rt := returnTo
	d := &flowData{
		Authorize: true, Locale: localeOf(r, t, i18n.Hints{UILocales: uiLocalesOf(returnTo)}),
		SessionID: s.ID, IdentityID: ident.ID,
	}
	d.setIdentifier(identifierOf(ident))
	d.setACRValues(acrOf(returnTo))
	f, _, err := e.create(w, r, t, c, typeStepUp, modeBrowser, &rt, d)
	if err != nil {
		return "", err
	}
	return f.ID, nil
}

// startStepUp sets the definition of the sign_in flow, the target ACR value, and
// the step_up step with the methods of the identity. If the sign_in flow is
// disabled, the step_up flow is disabled too. The new factors must give at least
// the ACR value of the session if the person can get it: a new authentication time
// with a lower level would tell a client that the session has a recent
// authentication at its level. Else the session gets the lower level.
func startStepUp(ctx context.Context, e *Engine, t *store.Tenant, f *store.Flow, d *flowData) error {
	s, err := e.d.Store.Q().GetSession(ctx, t.ID, d.SessionID)
	if err != nil {
		return err
	}
	d.Auth.MinACR = s.ACR
	o, m, err := e.stepUpOp(ctx, t, f, d)
	if err != nil {
		return err
	}
	if err := o.resolveTarget(m); err != nil {
		return err
	}
	return o.enterChoice(stepStepUp, m)
}

// stepUpOp returns the operation of a new step_up flow, with the definition of the
// sign_in flow, and the methods of the identity.
func (e *Engine) stepUpOp(ctx context.Context, t *store.Tenant, f *store.Flow, d *flowData) (*op, *identityMethods, error) {
	q := e.d.Store.Q()
	def, err := q.GetFlowDefinition(ctx, t.ID, typeSignIn)
	if err != nil {
		return nil, nil, err
	}
	if !def.Definition.Enabled {
		return nil, nil, httpx.E(httpx.ErrFlowDisabled, "")
	}
	d.Def = def.Definition
	o := &op{e: e, ctx: ctx, q: q, t: t, f: f, d: d, now: time.Now().UTC()}
	m, err := o.loadMethods()
	if err != nil {
		return nil, nil, err
	}
	return o, m, nil
}

// CanStepUp tells if the person of the session s can get the ACR value acr in a new
// step_up flow. The methods of the identity must satisfy the rule of the flow with
// that target. The authorize endpoint uses it to select the first requested value
// that the person can get. It changes nothing.
func (e *Engine) CanStepUp(ctx context.Context, t *store.Tenant, s *store.Session, acr string) (bool, error) {
	// The authorize endpoint starts a browser flow.
	f := &store.Flow{TenantID: t.ID, Type: typeStepUp, Mode: modeBrowser}
	d := &flowData{SessionID: s.ID, IdentityID: s.IdentityID}
	d.setACRValues([]string{acr})
	o, m, err := e.stepUpOp(ctx, t, f, d)
	var he *httpx.Error
	if errors.Is(err, store.ErrNotFound) || (errors.As(err, &he) && he.Code == httpx.ErrFlowDisabled) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if m.ident.State != "active" {
		return false, nil
	}
	d.setIdentifier(identifierOf(m.ident))
	offer, _, err := o.offerFor(m)
	if err != nil {
		return false, err
	}
	return o.canReach(m, offer), nil
}

// stepUpSatisfied is the rule of the step_up flow: the rule of the settings flow
// (settingsSatisfied) and the target ACR value of the flow. Only the new factors count for the
// target. Thus a request for AAL2 with max_age gets a new authentication at AAL2.
func stepUpSatisfied(o *op, m *identityMethods) bool {
	return settingsSatisfied(o, m) && session.MeetsACR(o.d.Auth.acr(), o.d.Auth.TargetACR)
}

// stepUpAuthenticated records the new authentication in the session and completes
// the flow.
func stepUpAuthenticated(o *op) error {
	s, err := o.q.GetSessionForUpdate(o.ctx, o.t.ID, o.d.SessionID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if s == nil || !s.Active(o.now) {
		return httpx.E(httpx.ErrUnauthenticated, "")
	}
	// The level of the session stays, unless it was out of reach (resolveTarget).
	if err := o.reauthenticate(s, o.d.Auth.MinACR != ""); err != nil {
		return err
	}
	o.sess = s
	return o.complete()
}
