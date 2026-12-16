// Package tenant keeps the configuration of each tenant and finds the tenant of each
// public request.
package tenant

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/oathid/oathid/internal/hostname"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/store"
)

type ctxKey struct{}

type noTenantKey struct{}

// WithNoTenant returns a context that tells that Resolve found no tenant for the
// request. Then Middleware gives not_found without a second lookup.
func WithNoTenant(ctx context.Context) context.Context {
	return context.WithValue(ctx, noTenantKey{}, true)
}

// NoTenant tells if the context is from WithNoTenant.
func NoTenant(ctx context.Context) bool {
	none, _ := ctx.Value(noTenantKey{}).(bool)
	return none
}

// testHook, if it is set, runs at the stages of a load of the resolver: before the
// query of a tenant, and after each load before the write to the cache. Only tests
// set it.
var testHook atomic.Pointer[func(stage string)]

func runTestHook(stage string) {
	if h := testHook.Load(); h != nil {
		(*h)(stage)
	}
}

// WithTenant returns a context with the tenant.
func WithTenant(ctx context.Context, t *store.Tenant) context.Context {
	return context.WithValue(ctx, ctxKey{}, t)
}

// FromContext returns the tenant of the request, or nil.
func FromContext(ctx context.Context) *store.Tenant {
	t, _ := ctx.Value(ctxKey{}).(*store.Tenant)
	return t
}

// SlugPattern is the rule of the slug of a tenant.
const SlugPattern = `^[a-z0-9][a-z0-9-]{1,62}$`

var slugRe = regexp.MustCompile(SlugPattern)

// ValidSlug tells if s agrees with SlugPattern. The Admin API makes a tenant only
// with a valid slug.
func ValidSlug(s string) bool { return len(s) <= 63 && slugRe.MatchString(s) }

// ValidDomain tells if d is a valid domain of a tenant: a host and an optional port,
// with hostname.MaxInput bytes or fewer. The rules of the host name are in the
// package hostname. The Admin API sets a domain only if it is valid.
func ValidDomain(d string) bool {
	if d == "" || len(d) > hostname.MaxInput || strings.ContainsAny(d, "/?#@ \t") {
		return false
	}
	u, err := url.Parse("http://" + d)
	return err == nil && u.Host == d && u.Hostname() != ""
}

// Resolver finds the tenant of a public request: from the "/t/{slug}" prefix of the
// path, then from the host. If FallbackSlug is set, a request that matches no tenant
// gets that tenant (dev only). Resolve gives the host rules.
//
// The keys of the cache are "slug:" and a slug, and "host:" and a canonical host
// without the port. The request gives the keys. Thus the cache has limits:
//   - A slug or a host that is not valid gets no lookup and no entry.
//   - byKey has only tenants that exist: the tenant of a slug, or the tenant with a
//     domain that has a host (store.HostOwner).
//   - misses and oldMisses have the keys without a tenant, each at most maxMisses/2.
//     If misses is full, it becomes oldMisses, and the keys of oldMisses go away.
//   - Each lookup that writes to the cache removes the expired entries, at most one
//     time in each cacheTTL.
//
// Concurrent loads of one key make one query (flight). A request that waits for a
// load stops with its context, and the load continues with its own context. A load
// that started before Invalidate does not write its result (gen).
type Resolver struct {
	Store        *store.Store
	FallbackSlug string

	mu        sync.Mutex
	byKey     map[string]cached
	misses    map[string]time.Time
	oldMisses map[string]time.Time
	swept     time.Time
	origins   map[string]cachedOrigins
	apps      map[string]cachedApps
	// gen is the number of calls of Invalidate.
	gen    uint64
	flight singleflight.Group
	loads  atomic.Int64
	// clock gives the time if it is set (SetClock). Else the time is time.Now.
	clock atomic.Pointer[func() time.Time]
}

type cached struct {
	t  *store.Tenant
	at time.Time
}

type cachedOrigins struct {
	set map[string]bool
	at  time.Time
}

const (
	cacheTTL = 10 * time.Second
	// maxMisses is the maximum number of keys without a tenant in the cache.
	maxMisses = 1024
	// loadTimeout is the maximum time of a load. The load does not stop with the
	// request that started it, because other requests can wait for it.
	loadTimeout = 2 * time.Second
)

// NewResolver makes a resolver.
func NewResolver(s *store.Store, fallbackSlug string) *Resolver {
	return &Resolver{Store: s, FallbackSlug: fallbackSlug, byKey: map[string]cached{}, misses: map[string]time.Time{},
		oldMisses: map[string]time.Time{}, origins: map[string]cachedOrigins{}, apps: map[string]cachedApps{}}
}

// Invalidate removes all cached tenants, keys without a tenant, origins and native
// apps. A load that started before Invalidate does not write to the cache.
func (r *Resolver) Invalidate() {
	r.mu.Lock()
	r.gen++
	r.byKey = map[string]cached{}
	r.misses = map[string]time.Time{}
	r.oldMisses = map[string]time.Time{}
	r.origins = map[string]cachedOrigins{}
	r.apps = map[string]cachedApps{}
	r.mu.Unlock()
}

// Loads returns the number of database loads of the resolver: tenants, origins and
// native apps.
func (r *Resolver) Loads() int64 { return r.loads.Load() }

// SetClock sets the clock of the cache. Tests use it.
func (r *Resolver) SetClock(clock func() time.Time) { r.clock.Store(&clock) }

// clockTime returns the time of the clock of the cache.
func (r *Resolver) clockTime() time.Time {
	if c := r.clock.Load(); c != nil {
		return (*c)()
	}
	return time.Now()
}

// share runs load one time for each key, also if many requests call it at the same
// time. A request stops waiting when ctx ends. The load continues with its own
// context.
func (r *Resolver) share(ctx context.Context, key string, load func() (any, error)) (any, error) {
	select {
	case res := <-r.flight.DoChan(key, load):
		return res.Val, res.Err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// flightKey is the key of a load in r.flight. A load after Invalidate does not share
// the result of a load before it.
func flightKey(gen uint64, key string) string { return strconv.FormatUint(gen, 10) + " " + key }

// loadContext returns the context of a load: ctx without its cancel, with
// loadTimeout.
func loadContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), loadTimeout)
}

func (r *Resolver) lookup(ctx context.Context, key string, load func(ctx context.Context) (*store.Tenant, error)) (*store.Tenant, error) {
	now := r.clockTime()
	r.mu.Lock()
	if c, ok := r.byKey[key]; ok && now.Sub(c.at) < cacheTTL {
		r.mu.Unlock()
		return c.t, nil
	}
	at, ok := r.misses[key]
	if !ok {
		at, ok = r.oldMisses[key]
	}
	if ok && now.Sub(at) < cacheTTL {
		r.mu.Unlock()
		return nil, nil
	}
	gen := r.gen
	r.mu.Unlock()
	v, err := r.share(ctx, flightKey(gen, key), func() (any, error) {
		r.loads.Add(1)
		lctx, cancel := loadContext(ctx)
		defer cancel()
		runTestHook("lookup.load")
		t, err := load(lctx)
		if errors.Is(err, store.ErrNotFound) {
			t, err = nil, nil
		}
		if err != nil {
			return nil, err
		}
		runTestHook("lookup.loaded")
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.gen != gen {
			// Invalidate ran during the load: the result can be expired.
			return t, nil
		}
		r.sweep(now)
		delete(r.oldMisses, key)
		if t != nil {
			r.byKey[key] = cached{t: t, at: now}
			delete(r.misses, key)
			return t, nil
		}
		delete(r.byKey, key)
		if _, ok := r.misses[key]; !ok && len(r.misses) >= maxMisses/2 {
			// misses is full: it becomes oldMisses, and the keys of oldMisses go away.
			r.oldMisses, r.misses = r.misses, map[string]time.Time{}
		}
		r.misses[key] = now
		return t, nil
	})
	if err != nil {
		return nil, err
	}
	t, _ := v.(*store.Tenant)
	return t, nil
}

// sweep removes the expired entries of the caches, at most one time in each
// cacheTTL. The caller holds r.mu.
func (r *Resolver) sweep(now time.Time) {
	if now.Sub(r.swept) < cacheTTL {
		return
	}
	r.swept = now
	for k, c := range r.byKey {
		if now.Sub(c.at) >= cacheTTL {
			delete(r.byKey, k)
		}
	}
	for k, at := range r.misses {
		if now.Sub(at) >= cacheTTL {
			delete(r.misses, k)
		}
	}
	for k, at := range r.oldMisses {
		if now.Sub(at) >= cacheTTL {
			delete(r.oldMisses, k)
		}
	}
	for k, c := range r.origins {
		if now.Sub(c.at) >= cacheTTL {
			delete(r.origins, k)
		}
	}
	for k, c := range r.apps {
		if now.Sub(c.at) >= cacheTTL {
			delete(r.apps, k)
		}
	}
}

// Resolve finds the tenant of the request. It returns the tenant and the path
// without the "/t/{slug}" prefix.
//
// A host of a tenant with a domain is the host of its domain or of its issuer, and
// it serves only that tenant: the cookies of a browser on that host belong to it.
// The comparison uses the canonical host without the port (hostname.Canonical),
// because browsers do not separate cookies by port. Thus such a host does not serve
// the "/t/{slug}" path of a different tenant or the fallback tenant. The domain of
// a tenant, with its port, serves that tenant.
func (r *Resolver) Resolve(req *http.Request) (*store.Tenant, string, error) {
	ctx := req.Context()
	q := r.Store.Q()
	path := req.URL.Path
	// A Host header that is not a host name serves no tenant. A slug or a host that
	// is not valid cannot be the key of a tenant. It gets no lookup, no query and no
	// cache entry.
	host, domain := hostname.Canonical(req.Host), hostname.CanonicalPort(req.Host)
	if host == "" || domain == "" {
		return nil, path, nil
	}
	var holder *store.Tenant
	held := false
	// holderOf returns the tenant with a domain that has the host (store.HostOwner),
	// or nil. The lookup occurs one time for each request.
	holderOf := func() (*store.Tenant, error) {
		if !held {
			o, err := r.lookup(ctx, "host:"+host, func(ctx context.Context) (*store.Tenant, error) { return q.HostOwner(ctx, host) })
			if err != nil {
				return nil, err
			}
			holder, held = o, true
		}
		return holder, nil
	}
	// served tells if the host serves the tenant t of a "/t/{slug}" path or the
	// fallback tenant: no different tenant with a domain has the host.
	served := func(t *store.Tenant) (bool, error) {
		if hostname.URLHost(t.Issuer) == host {
			// The host rules of the store give the host of the issuer of t to no
			// different tenant with a domain.
			return true, nil
		}
		o, err := holderOf()
		return o == nil || o.ID == t.ID, err
	}
	rest, prefixed := strings.CutPrefix(path, "/t/")
	slug, tail, _ := strings.Cut(rest, "/")
	if prefixed && ValidSlug(slug) {
		t, err := r.lookup(ctx, "slug:"+slug, func(ctx context.Context) (*store.Tenant, error) { return q.GetTenantBySlug(ctx, slug) })
		if err != nil {
			return nil, "", err
		}
		if t != nil && (t.Domain == nil || issuerHasPrefix(t.Issuer)) {
			ok, err := served(t)
			if err != nil {
				return nil, "", err
			}
			if ok {
				return t, "/" + tail, nil
			}
		}
	}
	o, err := holderOf()
	if err != nil {
		return nil, "", err
	}
	// The store keeps each domain in the canonical form (hostname.CanonicalPort).
	if o != nil && o.Domain != nil && *o.Domain == requestDomain(domain, o.Issuer) {
		return o, path, nil
	}
	if r.FallbackSlug != "" {
		t, err := r.lookup(ctx, "slug:"+r.FallbackSlug, func(ctx context.Context) (*store.Tenant, error) {
			return q.GetTenantBySlug(ctx, r.FallbackSlug)
		})
		if err != nil {
			return nil, "", err
		}
		if t != nil {
			ok, err := served(t)
			if err != nil {
				return nil, "", err
			}
			if ok {
				return t, path, nil
			}
		}
	}
	return nil, path, nil
}

// requestDomain returns the domain form of the request host for a tenant with the
// issuer issuer: without the port if the port is the default port of the scheme of
// the issuer. A stored domain does not have that port, but a proxy can send it in
// the Host header.
func requestDomain(domain, issuer string) string {
	h, port, err := net.SplitHostPort(domain)
	if err != nil {
		return domain
	}
	u, err := url.Parse(issuer)
	if err != nil || port != hostname.DefaultPort(u.Scheme) {
		return domain
	}
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return h
}

func issuerHasPrefix(issuer string) bool {
	u, err := url.Parse(issuer)
	return err == nil && strings.HasPrefix(u.Path, "/t/")
}

// Middleware puts the tenant of the request in the context. A request for no tenant
// gets the not_found problem.
func (r *Resolver) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if t := FromContext(req.Context()); t != nil {
			if info := httpx.RequestInfoFrom(req.Context()); info != nil {
				info.TenantID = t.ID
			}
			next.ServeHTTP(w, req)
			return
		}
		var t *store.Tenant
		path := req.URL.Path
		var err error
		if !NoTenant(req.Context()) {
			t, path, err = r.Resolve(req)
		}
		if err != nil {
			httpx.WriteProblem(w, req, err)
			return
		}
		if t == nil {
			httpx.WriteProblem(w, req, httpx.E(httpx.ErrNotFound, "no tenant for this host"))
			return
		}
		if path != req.URL.Path {
			req.URL.Path = path
			req.URL.RawPath = ""
		}
		if info := httpx.RequestInfoFrom(req.Context()); info != nil {
			info.TenantID = t.ID
		}
		next.ServeHTTP(w, req.WithContext(WithTenant(req.Context(), t)))
	})
}

// RateKey returns the key of the rate limits of the public listener: the
// tenant and the network of the client (see httpx.ClientNetwork). It returns "" if
// the request has no tenant.
func RateKey(req *http.Request) string {
	t := FromContext(req.Context())
	if t == nil {
		return ""
	}
	return t.ID + " " + httpx.ClientNetwork(req)
}

// AllowedOrigin tells if the origin is an allowed origin of a client of the tenant,
// or the origin of the issuer or of the UI.
func (r *Resolver) AllowedOrigin(ctx context.Context, t *store.Tenant, origin string) bool {
	if origin == "" {
		return false
	}
	set, err := r.allowedOrigins(ctx, t)
	return err == nil && set[strings.TrimRight(origin, "/")]
}

// allowedOrigins returns the allowed origins of the tenant from the cache, or loads
// them.
func (r *Resolver) allowedOrigins(ctx context.Context, t *store.Tenant) (map[string]bool, error) {
	now := r.clockTime()
	r.mu.Lock()
	c, ok := r.origins[t.ID]
	gen := r.gen
	r.mu.Unlock()
	if ok && now.Sub(c.at) <= cacheTTL {
		return c.set, nil
	}
	v, err := r.share(ctx, flightKey(gen, "origins:"+t.ID), func() (any, error) {
		r.loads.Add(1)
		lctx, cancel := loadContext(ctx)
		defer cancel()
		set := map[string]bool{OriginOf(t.Issuer): true, OriginOf(t.UIURL): true}
		cursor := ""
		for {
			cs, next, err := r.Store.Q().ListClients(lctx, t.ID, store.Page{Limit: 200, Cursor: cursor})
			if err != nil {
				return nil, err
			}
			for _, cl := range cs {
				for _, o := range cl.AllowedOrigins {
					set[strings.TrimRight(o, "/")] = true
				}
			}
			if next == "" {
				break
			}
			cursor = next
		}
		runTestHook("origins.loaded")
		r.mu.Lock()
		if r.gen == gen {
			r.origins[t.ID] = cachedOrigins{set: set, at: now}
		}
		r.mu.Unlock()
		return set, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(map[string]bool), nil
}

// OriginOf returns the origin (scheme, host and port) of a URL.
func OriginOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// CORS adds the CORS headers for the allowed origins of the tenant. It answers
// preflight requests.
func (r *Resolver) CORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		origin := req.Header.Get("Origin")
		t := FromContext(req.Context())
		if origin != "" && t != nil && r.AllowedOrigin(req.Context(), t, origin) {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Set("Access-Control-Expose-Headers", "ETag, Retry-After, RateLimit, RateLimit-Policy, traceparent")
			h.Add("Vary", "Origin")
			if req.Method == http.MethodOptions && req.Header.Get("Access-Control-Request-Method") != "" {
				h.Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
				h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-OathID-CSRF, X-OathID-Flow-Token, traceparent, If-None-Match, DPoP")
				h.Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, req)
	})
}

// Secure tells if the issuer of the tenant uses https. Cookies get the "__Host-"
// prefix and the Secure attribute only then.
func Secure(t *store.Tenant) bool { return strings.HasPrefix(t.Issuer, "https://") }

// CookieName returns the name of a cookie for the tenant: "__Host-" and the base name
// with an https issuer, else the base name. The resolver can serve a tenant without
// a domain, or a tenant with the "/t/{slug}" prefix, on a host that other tenants
// share. Thus the cookie names of such a tenant also have the slug. A tenant with a
// domain and an issuer without that prefix operates only on its domain, which no
// different tenant has.
func CookieName(t *store.Tenant, base string) string {
	if t.Domain == nil || issuerHasPrefix(t.Issuer) {
		base += "_" + t.Slug
	}
	if Secure(t) {
		return "__Host-" + base
	}
	return base
}
