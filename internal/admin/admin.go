// Package admin serves the Admin API and enforces the admin roles.
package admin

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/importer"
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
	// RateLimit is the rate limit of the Admin API, for each API key. Nil
	// means no limit.
	RateLimit *httpx.RateLimiter
	// Dev is the dev role. Only the dev role accepts a module that operates only
	// in the dev role, for example sms.console.
	Dev bool
	// Intel tells which intelligence bundles are loaded. Nil: no bundle is loaded.
	Intel IntelState
	// Directories gives the directory module of a tenant, for the identity import
	// with the source directory. Nil: the import refuses that source.
	Directories hooks.Directories
}

// IntelState tells which intelligence bundles are loaded. intel.Set implements it.
type IntelState interface {
	Loaded(bundleType string) bool
}

// API is the Admin API.
type API struct {
	d Deps

	mu      sync.Mutex
	touched map[string]time.Time
}

// New makes the Admin API.
func New(d Deps) *API { return &API{d: d, touched: map[string]time.Time{}} }

// The roles of API keys.
const (
	RoleOwner        = "owner"
	RoleTenantAdmin  = "tenant_admin"
	RoleSupportAgent = "support_agent"
	RoleAuditor      = "auditor"
)

var validRoles = map[string]bool{RoleOwner: true, RoleTenantAdmin: true, RoleSupportAgent: true, RoleAuditor: true}

// Routes mounts the Admin API on r. r is the "/admin/v1" route.
func (a *API) Routes(r chi.Router) {
	all := allow(RoleOwner, RoleTenantAdmin, RoleSupportAgent, RoleAuditor)
	read := allow(RoleOwner, RoleTenantAdmin, RoleAuditor)
	write := allow(RoleOwner, RoleTenantAdmin)
	support := allow(RoleOwner, RoleTenantAdmin, RoleSupportAgent)
	owner := allow(RoleOwner)

	r.Group(func(r chi.Router) {
		// The limit applies after the authentication, thus a request without a valid
		// API key does not use the quota of a key.
		r.Use(a.authenticate, a.d.RateLimit.Middleware(apiKeyRateKey, nil))

		// All roles read the tenants. A key with assigned tenants gets only these
		// tenants: listTenants and loadTenant apply the tenants of the key. The role
		// support_agent reads only a summary of each tenant (readsFullTenant).
		r.With(all).Get("/tenants", a.listTenants)
		r.With(owner, a.idempotent).Post("/tenants", a.createTenant)
		r.Route("/tenants/{tenant_id}", func(r chi.Router) {
			r.Use(a.loadTenant)
			r.With(all).Get("/", a.getTenant)
			r.With(write).Patch("/", a.updateTenant)
			r.With(owner).Delete("/", a.deleteTenant)

			r.With(read).Get("/clients", a.listClients)
			r.With(write, a.idempotent).Post("/clients", a.createClient)
			r.With(read).Get("/clients/{client_id}", a.getClient)
			r.With(write).Patch("/clients/{client_id}", a.updateClient)
			r.With(write).Delete("/clients/{client_id}", a.deleteClient)
			r.With(write, a.idempotent).Post("/clients/{client_id}/rotate-secret", a.rotateClientSecret)

			r.With(all).Get("/identities", a.listIdentities)
			r.With(write, a.idempotent).Post("/identities", a.createIdentity)
			r.With(all).Get("/identities/{identity_id}", a.getIdentity)
			r.With(write).Patch("/identities/{identity_id}", a.updateIdentity)
			r.With(write).Delete("/identities/{identity_id}", a.deleteIdentity)
			r.With(all).Get("/identities/{identity_id}/credentials", a.listCredentials)
			r.With(write).Delete("/identities/{identity_id}/credentials/{credential_id}", a.deleteCredential)
			r.With(all).Get("/identities/{identity_id}/sessions", a.listSessions)
			r.With(support).Get("/identities/{identity_id}/export", a.exportIdentity)
			r.With(support).Delete("/identities/{identity_id}/sessions", a.revokeSessions)
			r.With(support, a.idempotent).Post("/identities/{identity_id}/unlock", a.unlockIdentity)
			r.With(support).Post("/identities/{identity_id}/reset-mfa", a.resetMFA)

			r.With(read).Get("/schemas", a.listSchemas)
			r.With(write, a.idempotent).Post("/schemas", a.createSchema)
			r.With(read).Get("/schemas/{schema_id}", a.getSchema)

			r.With(read).Get("/flow-definitions/{flow_type}", a.getFlowDefinition)
			r.With(write).Put("/flow-definitions/{flow_type}", a.putFlowDefinition)

			r.With(read).Get("/themes", a.listThemes)
			r.With(write, a.idempotent).Post("/themes", a.createTheme)
			r.With(read).Get("/themes/{theme_id}", a.getTheme)
			r.With(write).Patch("/themes/{theme_id}", a.updateTheme)
			r.With(write).Delete("/themes/{theme_id}", a.deleteTheme)

			r.With(read).Get("/risk-policy", a.getRiskPolicy)
			r.With(write).Put("/risk-policy", a.putRiskPolicy)

			r.With(read).Get("/keys", a.listKeys)
			r.With(write, a.idempotent).Post("/keys/rotate", a.rotateKeys)

			r.With(read).Get("/secrets", a.listSecrets)
			r.With(write).Put("/secrets/{name}", a.putSecret)
			r.With(write).Delete("/secrets/{name}", a.deleteSecret)

			r.With(read).Get("/webhooks", a.listWebhooks)
			r.With(write, a.idempotent).Post("/webhooks", a.createWebhook)
			r.With(read).Get("/webhooks/{webhook_id}", a.getWebhook)
			r.With(write).Patch("/webhooks/{webhook_id}", a.updateWebhook)
			r.With(write).Delete("/webhooks/{webhook_id}", a.deleteWebhook)
			r.With(write, a.idempotent).Post("/webhooks/{webhook_id}/test", a.testWebhook)

			r.With(read).Get("/identity-imports", a.listIdentityImports)
			r.With(write, a.idempotentStream(importer.MaxBody)).Post("/identity-imports", a.startIdentityImport)
			r.With(read).Get("/identity-imports/{import_id}", a.getIdentityImport)

			r.With(read).Get("/connections", a.listConnections)
			r.With(write, a.idempotent).Post("/connections", a.createConnection)
			r.With(read).Get("/connections/{connection_id}", a.getConnection)
			r.With(write).Patch("/connections/{connection_id}", a.updateConnection)
			r.With(write).Delete("/connections/{connection_id}", a.deleteConnection)

			r.With(all).Get("/audit-events", a.listAuditEvents)
		})

		r.With(owner).Get("/audit-events", a.listInstallAuditEvents)

		r.With(read).Get("/modules", a.listModules)

		r.With(owner).Get("/api-keys", a.listAPIKeys)
		r.With(owner, a.idempotent).Post("/api-keys", a.createAPIKey)
		r.With(owner).Delete("/api-keys/{key_id}", a.revokeAPIKey)

		r.With(all).Get("/me", a.getPrincipal)
	})
}

type ctxKey int

const (
	apiKeyCtx ctxKey = iota + 1
	tenantCtx
)

func apiKeyFrom(ctx context.Context) *store.APIKey {
	k, _ := ctx.Value(apiKeyCtx).(*store.APIKey)
	return k
}

// apiKeyRateKey returns the key of the rate limit: the ID of the API key.
func apiKeyRateKey(r *http.Request) string {
	if k := apiKeyFrom(r.Context()); k != nil {
		return k.ID
	}
	return ""
}

func tenantFrom(ctx context.Context) *store.Tenant {
	t, _ := ctx.Value(tenantCtx).(*store.Tenant)
	return t
}

// maxKeyLen is the maximum length of an API key in the Authorization header.
const maxKeyLen = 256

func bearer(r *http.Request) (string, bool) {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	scheme, token, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, "oak_") || len(token) > maxKeyLen {
		return "", false
	}
	return token, true
}

func unauthenticated(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	httpx.WriteProblem(w, r, httpx.E(httpx.ErrUnauthenticated, "send a valid API key in the Authorization header"))
}

// authenticate finds the API key of the request and puts the key and the actor in
// the context. If the request has no key, an unknown key or a revoked key, the
// response is the unauthenticated problem.
func (a *API) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := bearer(r)
		if !ok {
			unauthenticated(w, r)
			return
		}
		k, err := a.d.Store.Q().GetAPIKeyByHash(r.Context(), id.Hash(raw))
		if errors.Is(err, store.ErrNotFound) {
			unauthenticated(w, r)
			return
		}
		if err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
		if k.RevokedAt != nil {
			unauthenticated(w, r)
			return
		}
		a.touch(k)
		ctx := audit.WithActor(r.Context(), audit.Actor{Type: audit.ActorAPIKey, ID: k.ID, IP: httpx.ClientIP(r)})
		ctx = context.WithValue(ctx, apiKeyCtx, k)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// touch records the use of an API key, at most one time each minute for each key.
// The write runs in the background and does not stop the request.
func (a *API) touch(k *store.APIKey) {
	now := time.Now().UTC()
	if k.LastUsedAt != nil && now.Sub(*k.LastUsedAt) < time.Minute {
		return
	}
	a.mu.Lock()
	if last, ok := a.touched[k.ID]; ok && now.Sub(last) < time.Minute {
		a.mu.Unlock()
		return
	}
	a.touched[k.ID] = now
	a.mu.Unlock()
	keyID := k.ID
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := a.d.Store.Q().TouchAPIKey(ctx, keyID, now); err != nil {
			slog.Warn("record the use of an API key", "key_id", keyID, "err", err)
		}
	}()
}

// allow permits only the given roles.
func allow(roles ...string) func(http.Handler) http.Handler {
	set := map[string]bool{}
	for _, r := range roles {
		set[r] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			k := apiKeyFrom(r.Context())
			if k == nil || !set[k.Role] {
				httpx.WriteProblem(w, r, httpx.E(httpx.ErrForbidden, "the role of the API key does not permit this operation"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// permitsAllTenants tells if the API key can use all tenants: an owner key, or a
// key with the value ["*"] (issue #237).
func permitsAllTenants(k *store.APIKey) bool {
	return k != nil && (k.Role == RoleOwner || k.AllTenants)
}

// permitsTenant tells if the API key can use the tenant: all tenants
// (permitsAllTenants), or a tenant of the list of the key. A key of a different
// role with an empty list can use no tenant.
func permitsTenant(k *store.APIKey, tenantID string) bool {
	if k == nil {
		return false
	}
	return permitsAllTenants(k) || slices.Contains(k.TenantIDs, tenantID)
}

// loadTenant reads the tenant of the path and puts it in the context. A tenant that
// does not exist, or that the API key cannot use, gets the not_found problem. Thus
// the key does not learn which tenants exist.
func (a *API) loadTenant(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tid := chi.URLParam(r, "tenant_id")
		if !permitsTenant(apiKeyFrom(r.Context()), tid) {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrNotFound, "the tenant does not exist"))
			return
		}
		t, err := a.d.Store.Q().GetTenant(r.Context(), tid)
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrNotFound, "the tenant does not exist"))
			return
		}
		if err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tenantCtx, t)))
	})
}

func (a *API) invalidateTenants() {
	if a.d.Tenants != nil {
		a.d.Tenants.Invalidate()
	}
}
