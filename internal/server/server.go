// Package server connects the modules of OathID and runs the listeners and the
// worker.
package server

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/oathid/oathid/internal/admin"
	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/flow"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/hostname"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/importer"
	"github.com/oathid/oathid/internal/intel"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/modaccess"
	"github.com/oathid/oathid/internal/modconfig"
	"github.com/oathid/oathid/internal/oidc"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/telemetry"
	"github.com/oathid/oathid/internal/tenant"
	"github.com/oathid/oathid/internal/upstream"
	"github.com/oathid/oathid/module"
)

// SetupLogging sets JSON logs on stderr with the level. The logs have the trace,
// span and tenant IDs of the context, and the handler redacts personal data and
// secrets (see telemetry.NewLogHandler).
func SetupLogging(level string) {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	slog.SetDefault(slog.New(telemetry.NewLogHandler(os.Stderr, l)))
}

// App holds the connected modules.
type App struct {
	Cfg      config.Config
	Store    *store.Store
	Keys     *keys.Manager
	Tenants  *tenant.Resolver
	Sessions *session.Manager
	Risk     *risk.Engine
	Hooks    *hooks.Client
	Flows    *flow.Engine
	OIDC     *oidc.Provider
	Admin    *admin.API
	Worker   *events.Worker
	// Imports runs the identity import jobs.
	Imports *importer.Worker
	// Intel holds the loaded intelligence bundles. LoadIntel adds them.
	Intel *intel.Set
	// FlowLimit is the rate limit of the Flow API. Nil means no limit.
	FlowLimit *httpx.RateLimiter
	// Build is the build information of the oathid_build_info metric.
	Build telemetry.BuildInfo
	// metrics has the collectors that read the store.
	metrics *prometheus.Registry
	// trusted are the proxies that can set X-Forwarded-For.
	trusted []netip.Prefix
	// forwardedIgnored is true after the first request with X-Forwarded-For from a
	// loopback, private or link-local peer that is not a trusted proxy.
	forwardedIgnored atomic.Bool
	// intelKeys are the public keys of OATHID_INTEL_PUBLIC_KEYS.
	intelKeys []ed25519.PublicKey
	// ready keeps the result of the readiness endpoint of the two listeners.
	ready *readiness
}

// ignoredForwarded returns the callback of httpx.ClientAddress for a listener: it
// counts the request and sets the warning of the readiness endpoint.
func (a *App) ignoredForwarded(listener string) func() {
	return func() {
		telemetry.ForwardedIgnored(listener)
		a.forwardedIgnored.Store(true)
	}
}

// The names of the rate limit policies in the RateLimit and RateLimit-Policy
// fields.
const (
	PolicyFlow  = "flow"
	PolicyOAuth = "oauth"
	PolicyAdmin = "admin"
)

// BuildInfo identifies the binary: the values of main.version, main.commit and
// main.date.
type BuildInfo = telemetry.BuildInfo

// New connects the modules. The store must be open and migrated.
func New(cfg config.Config, s *store.Store, km *keys.Manager) (*App, error) {
	fallback := ""
	if cfg.SeedDev || cfg.Dev {
		fallback = tenant.DevSlug
	}
	trusted, err := httpx.ParseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("OATHID_TRUSTED_PROXIES: %w", err)
	}
	policy, err := outbound.Parse(cfg.OutboundAllowedNetworks)
	if err != nil {
		return nil, fmt.Errorf("OATHID_OUTBOUND_ALLOWED_NETWORKS: %w", err)
	}
	for _, w := range policy.Warnings() {
		slog.Warn(w)
	}
	// A binary with an incorrect configuration schema of a module does not start.
	if err := modconfig.CheckSchemas(); err != nil {
		return nil, err
	}
	// Each module gets the accesses that it declared (issue #30).
	if km.ModuleCore() == nil {
		km.SetModuleCore(modaccess.New(s, km.MasterKey(), modaccess.Upstream(moduleUpstream(cfg, policy))))
	}
	a := &App{Cfg: cfg, Store: s, Keys: km, Build: BuildInfo{Version: "dev", Commit: "none", Date: "unknown"}, trusted: trusted,
		Intel: &intel.Set{}}
	if err := a.intelConfig(); err != nil {
		return nil, err
	}
	rl := cfg.RateLimits
	a.FlowLimit = httpx.NewRateLimiter(PolicyFlow, rl.Flow, rl.Window)
	a.metrics = telemetry.NewRegistry(s, func() telemetry.BuildInfo { return a.Build })
	ready, err := newReadiness(s, km)
	if err != nil {
		return nil, err
	}
	a.ready = ready
	a.Tenants = tenant.NewResolver(s, fallback)
	a.Sessions = session.New(s)
	a.Risk = risk.New(s)
	conns := connectors.NewSet(connectors.Config{Dev: cfg.Dev, Core: km.ModuleCore()})
	a.Hooks = hooks.New(km.MasterKey(), policy)
	a.Hooks.SetDev(cfg.Dev)
	// A migrate_credential hook with the module directory uses the directory module
	// of the tenant (record 0032, item 71).
	a.Hooks.SetDirectories(conns)
	a.Flows = flow.New(flow.Deps{
		Store: s, Tenants: a.Tenants, Sessions: a.Sessions, Keys: km, Risk: a.Risk, Hooks: a.Hooks, Breached: a.Intel,
		Connectors: conns,
		// Only the dev role accepts http URLs of a connection (record 0032, item 70).
		Upstream: upstream.NewClient(upstream.Config{Policy: policy, AllowHTTP: cfg.Dev}),
		Dev:      cfg.Dev,
	})
	p, err := oidc.New(oidc.Deps{
		Store: s, Tenants: a.Tenants, Sessions: a.Sessions, Keys: km, Risk: a.Risk, Hooks: a.Hooks, Flows: a.Flows,
		RateLimit: httpx.NewRateLimiter(PolicyOAuth, rl.OAuth, rl.Window),
	})
	if err != nil {
		return nil, err
	}
	a.OIDC = p
	a.Flows.SetCodeIssuer(p)
	a.Admin = admin.New(admin.Deps{
		Store: s, Keys: km, Tenants: a.Tenants, Sessions: a.Sessions, Risk: a.Risk,
		RateLimit: httpx.NewRateLimiter(PolicyAdmin, rl.Admin, rl.Window),
		Dev:       cfg.Dev, Intel: a.Intel, Directories: conns,
	})
	a.Worker = events.NewWorker(events.WorkerConfig{
		Store: s, MasterKey: km.MasterKey(), SMTPURL: cfg.SMTPURL, Console: consoleEmail(cfg), Dev: cfg.Dev,
		ModuleCore: km.ModuleCore(), Outbound: policy,
	})
	a.Imports = importer.NewWorker(s, 0)
	return a, nil
}

// logTenantWarnings writes a warning to the log for each tenant that uses sms.smpp
// with "tls": false (record 0032, item 82). The warning has the tenant ID and the
// module ID only.
func (a *App) logTenantWarnings(ctx context.Context) {
	q := a.Store.Q()
	logDomainWarnings(ctx, q)
	ids, err := q.ListTenantIDs(ctx)
	if err != nil {
		slog.WarnContext(ctx, "tenant warnings: list the tenants", "err", err)
		return
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		ms, err := q.GetTenantModuleSettings(ctx, id)
		if err != nil {
			slog.WarnContext(ctx, "tenant warnings: read the module settings", "tenant", id, "err", err)
			continue
		}
		if connectors.SMPPPlaintext(ms.Modules, ms.Config) {
			slog.WarnContext(ctx, "the SMPP connector of the tenant sends the password without encryption: set tls to true",
				"tenant", id, "module", connectors.SMSSMPP)
		}
	}
}

// logDomainWarnings writes a warning for each tenant with a domain that the resolver
// does not look up. Such a domain is not in the canonical form
// (hostname.CanonicalPort). The store writes only that form, but a different
// version of Go or of the IDNA code can give a different form.
func logDomainWarnings(ctx context.Context, q *store.Q) {
	cursor := ""
	for ctx.Err() == nil {
		ts, next, err := q.ListTenants(ctx, store.Page{Limit: 200, Cursor: cursor})
		if err != nil {
			slog.WarnContext(ctx, "tenant warnings: list the tenants", "err", err)
			return
		}
		for _, t := range ts {
			if t.Domain != nil && hostname.CanonicalPort(*t.Domain) != *t.Domain {
				slog.WarnContext(ctx, "the domain of the tenant is not in the canonical form: the tenant resolver does not find the tenant by its host",
					"tenant", t.ID, "domain", *t.Domain)
			}
		}
		if next == "" {
			return
		}
		cursor = next
	}
}

// intelConfig reads the public keys of the intelligence bundles and makes sure that
// the directory of the bundles is a directory. An incorrect value stops the start.
// Only the API role uses the bundles: a worker process ignores the two variables.
func (a *App) intelConfig() error {
	if !a.Cfg.RunsAPI() {
		return nil
	}
	if a.Cfg.IntelPublicKeys != "" {
		keys, err := intel.ReadPublicKeys(a.Cfg.IntelPublicKeys)
		if err != nil {
			return fmt.Errorf("OATHID_INTEL_PUBLIC_KEYS: %w", err)
		}
		a.intelKeys = keys
	}
	if a.Cfg.IntelDir == "" {
		return nil
	}
	if a.intelKeys == nil {
		return errors.New("OATHID_INTEL_DIR: set OATHID_INTEL_PUBLIC_KEYS also, else no bundle can load")
	}
	if fi, err := os.Stat(a.Cfg.IntelDir); err != nil {
		return fmt.Errorf("OATHID_INTEL_DIR: %w", err)
	} else if !fi.IsDir() {
		return fmt.Errorf("OATHID_INTEL_DIR: %s is not a directory", a.Cfg.IntelDir)
	}
	return nil
}

// LoadIntel examines the bundles of OATHID_INTEL_DIR and loads each valid bundle. It
// reads each bundle fully, thus it can take some minutes: Run calls it in the
// background. Until a bundle loads, the server operates without it.
func (a *App) LoadIntel(ctx context.Context) {
	if a.Cfg.IntelDir == "" || !a.Cfg.RunsAPI() {
		return
	}
	slog.InfoContext(ctx, "intelligence bundles: the signature check started", "dir", a.Cfg.IntelDir)
	if err := a.Intel.LoadDir(ctx, a.Cfg.IntelDir, a.intelKeys); err != nil {
		slog.ErrorContext(ctx, "intelligence bundles not loaded", "err", err)
	}
}

// PublicHandler returns the handler of the public listener.
func (a *App) PublicHandler() http.Handler {
	// A tenant with the "/t/{slug}" prefix: the resolver removes the prefix.
	return withPrefixStrip(a.publicRouter(), a.Tenants)
}

func (a *App) publicRouter() chi.Router {
	r := chi.NewRouter()
	// The tenant and CORS middlewares run at the root, thus a CORS preflight request
	// gets its answer also for a path that has no OPTIONS route. Trace runs before
	// Recover, thus the problem of a panic has the trace ID.
	r.Use(httpx.ClientAddress(a.trusted, a.ignoredForwarded("public")), httpx.Trace, httpx.Recover, metricsMiddleware("public"), a.tenantUnlessHealth, a.Tenants.CORS)
	r.NotFound(httpx.NotFound)
	r.MethodNotAllowed(httpx.MethodNotAllowed)
	a.healthRoutes(r)
	r.Route("/v1", func(r chi.Router) {
		// In a group, the limit applies after the routing, thus the metrics of a
		// refused request have the route of the request.
		r.Group(func(r chi.Router) {
			r.Use(a.FlowLimit.Middleware(tenant.RateKey, nil))
			a.Flows.Routes(r)
		})
	})
	a.OIDC.Routes(r)
	return r
}

// tenantUnlessHealth finds the tenant of each request, except the health endpoints.
func (a *App) tenantUnlessHealth(next http.Handler) http.Handler {
	withTenant := a.Tenants.Middleware(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/health/") {
			next.ServeHTTP(w, r)
			return
		}
		withTenant.ServeHTTP(w, r)
	})
}

// AdminHandler returns the handler of the admin listener.
func (a *App) AdminHandler() http.Handler { return a.adminRouter() }

func (a *App) adminRouter() chi.Router {
	r := chi.NewRouter()
	r.Use(httpx.ClientAddress(a.trusted, a.ignoredForwarded("admin")), httpx.Trace, httpx.Recover, metricsMiddleware("admin"))
	r.NotFound(httpx.NotFound)
	r.MethodNotAllowed(httpx.MethodNotAllowed)
	a.healthRoutes(r)
	// The default registry has the counters and the Go and process collectors. The
	// registry of the app has the collectors that read the store.
	r.Handle("/metrics", promhttp.HandlerFor(prometheus.Gatherers{prometheus.DefaultGatherer, a.metrics}, promhttp.HandlerOpts{
		// A failed collector does not stop the other metrics.
		ErrorHandling: promhttp.ContinueOnError,
	}))
	r.Route("/admin/v1", func(r chi.Router) { a.Admin.Routes(r) })
	return r
}

// withPrefixStrip resolves the tenant before chi routes the request, thus a path
// with the "/t/{slug}" prefix routes as a path without it.
func withPrefixStrip(next http.Handler, res *tenant.Resolver) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/t/") {
			t, path, err := res.Resolve(r)
			switch {
			case err != nil:
				// No second lookup in the tenant middleware.
				httpx.WriteProblem(w, r, err)
				return
			case t != nil:
				r.URL.Path = path
				r.URL.RawPath = ""
				r = r.WithContext(tenant.WithTenant(r.Context(), t))
			default:
				// The tenant middleware gives not_found without a second lookup.
				r = r.WithContext(tenant.WithNoTenant(r.Context()))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// WarningForwardedIgnored is the warning of the readiness endpoint after a request
// with X-Forwarded-For from a loopback, private or link-local peer that is not in
// OATHID_TRUSTED_PROXIES.
const WarningForwardedIgnored = "x_forwarded_for_ignored"

func (a *App) healthRoutes(r chi.Router) {
	r.Get("/health/live", func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	// The readiness endpoint has no authentication, on the two listeners. Its cost
	// does not depend on the number of requests or on the data (readiness).
	r.Get("/health/ready", func(w http.ResponseWriter, r *http.Request) {
		res := a.ready.result(r.Context())
		status := res.status
		body := map[string]any{"status": "ok", "checks": res.checks}
		if status != http.StatusOK {
			body["status"] = "unavailable"
		}
		// A warning does not change the status.
		if a.forwardedIgnored.Load() {
			body["warnings"] = []string{WarningForwardedIgnored}
		}
		httpx.WriteJSON(w, status, body)
	})
}

func open(ctx context.Context, cfg config.Config) (*store.Store, *keys.Manager, error) {
	s, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, nil, err
	}
	var lastErr error
	for i := 0; i < 30; i++ {
		if lastErr = s.Ping(ctx); lastErr == nil {
			break
		}
		slog.InfoContext(ctx, "the database is not ready: wait", "err", lastErr)
		select {
		case <-ctx.Done():
			s.Close()
			return nil, nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if lastErr != nil {
		s.Close()
		return nil, nil, fmt.Errorf("no connection to the database: %w", lastErr)
	}
	mk, err := keys.LoadMasterKey(cfg.MasterKeyFile, cfg.Dev)
	if err != nil {
		s.Close()
		return nil, nil, err
	}
	policy, err := outbound.Parse(cfg.OutboundAllowedNetworks)
	if err != nil {
		s.Close()
		return nil, nil, fmt.Errorf("OATHID_OUTBOUND_ALLOWED_NETWORKS: %w", err)
	}
	km := keys.NewManager(s, mk)
	// The dev seed can make the key driver of a tenant before New: set the core
	// part of the modules first.
	km.SetModuleCore(modaccess.New(s, mk, modaccess.Upstream(moduleUpstream(cfg, policy))))
	return s, km, nil
}

// moduleUpstream returns the configuration of the client and the dialer for the
// hosts of the module configurations of the tenants (record 0032, item 72). It uses
// the rules of the upstream connections: only the dev role accepts http (item 70).
func moduleUpstream(cfg config.Config, policy *outbound.Policy) upstream.Config {
	return upstream.Config{Policy: policy, AllowHTTP: cfg.Dev, Timeout: modaccess.ClientTimeout}
}

// MigrateUp applies the migrations.
func MigrateUp(ctx context.Context, cfg config.Config) error {
	s, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer s.Close()
	applied, err := s.Migrate(ctx)
	for _, v := range applied {
		slog.InfoContext(ctx, "migration applied", "version", v)
	}
	return err
}

// Bootstrap makes the first owner API key and returns it. It fails if an API key
// exists.
func Bootstrap(ctx context.Context, cfg config.Config, name string) (string, error) {
	s, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return "", err
	}
	defer s.Close()
	if _, err := s.Migrate(ctx); err != nil {
		return "", err
	}
	key := "oak_" + id.Secret(32)
	err = s.Tx(ctx, func(q *store.Q) error {
		n, err := q.CountAPIKeys(ctx)
		if err != nil {
			return err
		}
		if n > 0 {
			return errors.New("an API key exists: use the Admin API to make more keys")
		}
		return q.CreateAPIKey(ctx, &store.APIKey{ID: id.New(id.APIKey), Name: name, Role: "owner", KeyHash: id.Hash(key)})
	})
	return key, err
}

// maxHeaderBytes is the maximum size of the request headers on the public and admin
// listeners. It also limits the size of the host that the tenant resolver gets.
const maxHeaderBytes = 64 << 10

// listener returns the HTTP server of the public or the admin listener.
func listener(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: maxHeaderBytes}
}

// namedServer is a listener and its name.
type namedServer struct {
	name string
	srv  *http.Server
}

// apiListeners returns the public and the admin listeners of the API role.
func (a *App) apiListeners() []namedServer {
	return []namedServer{
		{"public", listener(a.Cfg.PublicAddr, a.PublicHandler())},
		{"admin", listener(a.Cfg.AdminAddr, a.AdminHandler())},
	}
}

// retryDrivers starts the key drivers that did not start again, until ctx ends. Run
// starts it. Tests change it.
var retryDrivers = (*keys.Manager).RetryDrivers

// prepareKeys prepares the keys before the process gets requests, in this sequence:
//
//  1. The master key must open the canary of the database (CheckMasterKey). Else
//     the start stops. This step is before the dev seed, because only a new
//     database without tenants gets a canary.
//  2. The dev seed, if the configuration has it.
//  3. Each key driver that the tenants select starts (StartDrivers). If a driver
//     does not start, the process is unavailable until a new start passes.
//  4. Each tenant gets the keys of each algorithm (EnsureAll). EnsureAll skips a
//     tenant whose driver did not start, or whose start runs.
func prepareKeys(ctx context.Context, cfg config.Config, s *store.Store, km *keys.Manager) error {
	if err := km.CheckMasterKey(ctx); err != nil {
		if errors.Is(err, keys.ErrMasterKey) {
			source := "the key of OATHID_MASTER_KEY_FILE"
			if cfg.MasterKeyFile == "" {
				source = "the dev master key (OATHID_MASTER_KEY_FILE is not set)"
			}
			return fmt.Errorf("%w: %s is not the key that made the database", err, source)
		}
		return err
	}
	if cfg.SeedDev || cfg.Dev {
		if err := tenant.SeedDev(ctx, s, km, cfg.DevAdminKey); err != nil {
			return err
		}
		slog.InfoContext(ctx, "dev seed ready", "tenant", tenant.DevSlug, "issuer", tenant.DevIssuer, "client_id", tenant.DevClientID)
	}
	if err := km.StartDrivers(ctx); err != nil {
		return err
	}
	// A tenant from an earlier release can lack the keys of an algorithm.
	if n, err := km.EnsureAll(ctx); err != nil {
		return err
	} else if n > 0 {
		slog.InfoContext(ctx, "signing keys made", "tenants", n)
	}
	return nil
}

// Run runs the process until ctx ends.
func Run(ctx context.Context, cfg config.Config, build BuildInfo) error {
	s, km, err := open(ctx, cfg)
	if err != nil {
		return err
	}
	defer s.Close()
	applied, err := s.Migrate(ctx)
	if err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	for _, v := range applied {
		slog.InfoContext(ctx, "migration applied", "version", v)
	}
	if err := prepareKeys(ctx, cfg, s, km); err != nil {
		return err
	}
	app, err := New(cfg, s, km)
	if err != nil {
		return err
	}
	// The retries of the key drivers stop when Run returns.
	retryCtx, stopRetries := context.WithCancel(ctx)
	defer stopRetries()
	go retryDrivers(km, retryCtx)
	app.Build = build
	slog.InfoContext(ctx, "OathID starting", "version", build.Version, "commit", build.Commit, "role", cfg.Role)
	// A module of a deprecated interface works for one more minor release only.
	for _, w := range module.Warnings() {
		slog.WarnContext(ctx, w)
	}
	// The tenant warnings do not delay the listeners.
	go app.logTenantWarnings(ctx)

	errc := make(chan error, 4)
	var servers []*http.Server
	if cfg.RunsAPI() {
		// The flows and the Admin API use the bundles.
		go app.LoadIntel(ctx)
		for _, l := range app.apiListeners() {
			srv, name := l.srv, l.name
			servers = append(servers, srv)
			go func() {
				slog.InfoContext(ctx, "listener started", "listener", name, "addr", srv.Addr)
				if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					errc <- fmt.Errorf("%s listener: %w", name, err)
				}
			}()
		}
	}
	// The workers have their own context: Run stops them on each exit path, also
	// after an error of a listener.
	wctx, stopWorkers := context.WithCancel(ctx)
	defer stopWorkers()
	var workerDone chan struct{}
	if cfg.RunsWorker() {
		workerDone = make(chan struct{})
		go func() {
			defer close(workerDone)
			if err := app.Worker.Run(wctx); err != nil && !errors.Is(err, context.Canceled) {
				errc <- fmt.Errorf("worker: %w", err)
			}
		}()
		go func() {
			if err := app.Imports.Run(wctx); err != nil && !errors.Is(err, context.Canceled) {
				errc <- fmt.Errorf("identity import worker: %w", err)
			}
		}()
		go app.cleanup(wctx)
	}
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	stopWorkers()
	shutdown, cancel := context.WithTimeout(context.Background(), shutdownTime)
	defer cancel()
	var wg sync.WaitGroup
	for _, srv := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = srv.Shutdown(shutdown)
		}()
	}
	if workerDone != nil {
		// When the outbox worker stops, it records the result of its current
		// delivery and ends the claims of the entries without a result. Then the
		// entries are due immediately for the next process.
		select {
		case <-workerDone:
		case <-shutdown.Done():
		}
	}
	wg.Wait()
	slog.InfoContext(ctx, "OathID stopped")
	return err
}

// shutdownTime is the maximum time of the stop of the listeners and the outbox
// worker. The worker needs events.StopTime to record its current result and end its
// claims.
var shutdownTime = max(10*time.Second, events.StopTime)

func (a *App) cleanup(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// A process of release 0.1 can make a tenant without ES256 keys, or rotate
		// the keys without a new ES256 next key. This repair runs before the deletes,
		// because the deletes of a large backlog can take a long time.
		if n, err := a.Keys.EnsureAll(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.WarnContext(ctx, "cleanup: signing keys", "err", err)
		} else if n > 0 {
			slog.InfoContext(ctx, "signing keys made", "tenants", n)
		}
		now := time.Now().UTC()
		q := a.Store.Q()
		ids, err := q.ListTenantIDs(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.WarnContext(ctx, "cleanup", "err", err)
			continue
		}
		// The cleanup deletes in batches. It stops when the process stops.
		for _, tid := range ids {
			if err := q.DeleteExpired(ctx, tid, now); err != nil {
				if ctx.Err() != nil {
					return
				}
				slog.WarnContext(ctx, "cleanup", "tenant", tid, "err", err)
			}
		}
		if err := q.DeleteExpiredIdempotency(ctx, now); err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.WarnContext(ctx, "cleanup", "err", err)
		}
	}
}

// consoleEmail tells if the worker prints emails, with their codes, on stdout. Only
// the dev role without SMTP does this. The serve roles never print codes: without
// SMTP, their emails stay in the outbox.
func consoleEmail(cfg config.Config) bool {
	return cfg.Dev && cfg.SMTPURL == ""
}
