// Package flow runs each flow as a state machine of steps. It keeps the flow state
// in PostgreSQL and returns the current step as UI nodes.
package flow

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"
	_ "github.com/go-webauthn/webauthn/webauthn" // Passkeys use go-webauthn.

	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// NativeAuth holds the OAuth values of a native flow.
type NativeAuth struct {
	CodeChallenge       string
	CodeChallengeMethod string
	Scope               string
	State               string
	Nonce               string
	RedirectURI         string
}

// CodeIssuer issues an authorization code at the end of a native flow. The oidc
// module implements it.
type CodeIssuer interface {
	IssueNativeCode(ctx context.Context, q *store.Q, t *store.Tenant, c *store.Client, s *store.Session, a NativeAuth) (string, error)
}

// Deps are the dependencies of the engine.
type Deps struct {
	Store    *store.Store
	Tenants  *tenant.Resolver
	Sessions *session.Manager
	Keys     *keys.Manager
	Risk     *risk.Engine
	Hooks    *hooks.Client
}

// Engine runs the flows.
type Engine struct {
	d     Deps
	codes CodeIssuer
}

// New makes an engine.
func New(d Deps) *Engine { return &Engine{d: d} }

// SetCodeIssuer sets the issuer of authorization codes for native flows.
func (e *Engine) SetCodeIssuer(c CodeIssuer) { e.codes = c }

// Routes mounts the Flow API on r. r is the "/v1" route.
func (e *Engine) Routes(r chi.Router) {}

// StartAuthorizeFlow starts a browser sign_in flow for the authorize endpoint. It sets
// the flow cookie on w. At the end of the flow, the result is a redirect to
// returnTo. It returns the flow ID.
func (e *Engine) StartAuthorizeFlow(w http.ResponseWriter, r *http.Request, t *store.Tenant, c *store.Client, returnTo string) (string, error) {
	return "", nil
}
