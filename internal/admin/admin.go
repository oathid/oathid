// Package admin serves the Admin API and enforces the admin roles.
package admin

import (
	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// Deps are the dependencies of the Admin API.
type Deps struct {
	Store    *store.Store
	Keys     *keys.Manager
	Tenants  *tenant.Resolver
	Sessions *session.Manager
	Risk     *risk.Engine
}

// API is the Admin API.
type API struct {
	d Deps
}

// New makes the Admin API.
func New(d Deps) *API { return &API{d: d} }

// Routes mounts the Admin API on r. r is the "/admin/v1" route.
func (a *API) Routes(r chi.Router) {}
