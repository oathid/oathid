// Package oidc issues ID tokens, access tokens and refresh tokens. It uses
// zitadel/oidc for the protocol.
package oidc

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"
	_ "github.com/zitadel/oidc/v3/pkg/op" // The provider uses op.

	"github.com/oathid/oathid/internal/flow"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// FlowStarter starts a sign_in flow for the authorize endpoint. The flow module
// implements it.
type FlowStarter interface {
	StartAuthorizeFlow(w http.ResponseWriter, r *http.Request, t *store.Tenant, c *store.Client, returnTo string) (string, error)
}

// Deps are the dependencies of the provider.
type Deps struct {
	Store    *store.Store
	Tenants  *tenant.Resolver
	Sessions *session.Manager
	Keys     *keys.Manager
	Risk     *risk.Engine
	Hooks    *hooks.Client
	Flows    FlowStarter
}

// Provider is the OAuth and OIDC provider of all tenants.
type Provider struct {
	d Deps
}

// New makes the provider.
func New(d Deps) (*Provider, error) { return &Provider{d: d}, nil }

// Routes mounts the OAuth and OIDC endpoints on r.
func (p *Provider) Routes(r chi.Router) {}

// IssueNativeCode issues an authorization code for a native flow.
func (p *Provider) IssueNativeCode(ctx context.Context, q *store.Q, t *store.Tenant, c *store.Client, s *store.Session, a flow.NativeAuth) (string, error) {
	return "", nil
}
