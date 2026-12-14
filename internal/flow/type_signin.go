package flow

import (
	"context"
	"log/slog"

	"github.com/oathid/oathid/internal/store"
)

// The sign_in flow: the identifier step with an email code or a passkey, then the
// code step and the optional passkey_enroll step. An unknown email address can
// register through the same steps if the definition permits it. For a client without
// the first-party flag, a flow of the authorize endpoint ends with the consent step.
func init() {
	registerFlowKind(typeSignIn, flowKind{prepare: prepareSignIn, result: signInResult})
}

// prepareSignIn adds the options of a discoverable passkey sign-in to a new flow.
func prepareSignIn(ctx context.Context, e *Engine, t *store.Tenant, d *flowData) {
	if !d.has(methodPasskey) {
		return
	}
	if err := e.beginLogin(t, d); err != nil {
		slog.WarnContext(ctx, "passkey options not available", "tenant", t.ID, "err", err)
	}
}
