// Package tenant keeps the configuration of each tenant and finds the tenant of each
// public request.
package tenant

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/store"
)

type ctxKey struct{}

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
// with 253 characters or fewer. The Admin API sets a domain only if it is valid.
func ValidDomain(d string) bool {
	if d == "" || len(d) > 253 || strings.ContainsAny(d, "/?#@ \t") {
		return false
	}
	u, err := url.Parse("http://" + d)
	return err == nil && u.Host == d && u.Hostname() != ""
}

// Resolver finds the tenant of a public request: first from the host, then from the
// "/t/{slug}" prefix of the path. If FallbackSlug is set, a request that matches no
// tenant gets that tenant (dev only).
//
// The request gives the keys of the cache. Thus the cache has limits:
//   - A slug or a host that is not valid gets no lookup and no entry.
//   - byKey has only tenants that exist.
//   - misses has the keys without a tenant, at most maxMisses.
//   - Each lookup that writes to the cache removes the expired entries, at most one
//     time in each cacheTTL.
type Resolver struct {
	Store        *store.Store
	FallbackSlug string

	mu      sync.Mutex
	byKey   map[string]cached
	misses  map[string]time.Time
	swept   time.Time
	origins map[string]cachedOrigins
	apps    map[string]cachedApps
	// clock gives the time. Tests change it.
	clock func() time.Time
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
)

// NewResolver makes a resolver.
func NewResolver(s *store.Store, fallbackSlug string) *Resolver {
	return &Resolver{Store: s, FallbackSlug: fallbackSlug, byKey: map[string]cached{}, misses: map[string]time.Time{},
		origins: map[string]cachedOrigins{}, apps: map[string]cachedApps{}, clock: time.Now}
}

// Invalidate removes all cached tenants, keys without a tenant, origins and native
// apps.
func (r *Resolver) Invalidate() {
	r.mu.Lock()
	r.byKey = map[string]cached{}
	r.misses = map[string]time.Time{}
	r.origins = map[string]cachedOrigins{}
	r.apps = map[string]cachedApps{}
	r.mu.Unlock()
}

func (r *Resolver) lookup(key string, load func() (*store.Tenant, error)) (*store.Tenant, error) {
	now := r.clock()
	r.mu.Lock()
	if c, ok := r.byKey[key]; ok && now.Sub(c.at) < cacheTTL {
		r.mu.Unlock()
		return c.t, nil
	}
	if at, ok := r.misses[key]; ok && now.Sub(at) < cacheTTL {
		r.mu.Unlock()
		return nil, nil
	}
	r.mu.Unlock()
	t, err := load()
	if errors.Is(err, store.ErrNotFound) {
		t, err = nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.sweep(now)
	if t != nil {
		r.byKey[key] = cached{t: t, at: now}
		delete(r.misses, key)
	} else {
		delete(r.byKey, key)
		if len(r.misses) < maxMisses {
			r.misses[key] = now
		}
	}
	r.mu.Unlock()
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
func (r *Resolver) Resolve(req *http.Request) (*store.Tenant, string, error) {
	ctx := req.Context()
	q := r.Store.Q()
	host := strings.ToLower(req.Host)
	path := req.URL.Path
	// A slug or a host that is not valid cannot be the key of a tenant. It gets no
	// lookup, no query and no cache entry.
	rest, prefixed := strings.CutPrefix(path, "/t/")
	slug, tail, _ := strings.Cut(rest, "/")
	if prefixed && ValidSlug(slug) {
		t, err := r.lookup("slug:"+slug, func() (*store.Tenant, error) { return q.GetTenantBySlug(ctx, slug) })
		if err != nil {
			return nil, "", err
		}
		if t != nil && t.Domain == nil {
			return t, "/" + tail, nil
		}
		if t != nil && issuerHasPrefix(t.Issuer) {
			return t, "/" + tail, nil
		}
	}
	if ValidDomain(host) {
		t, err := r.lookup("host:"+host, func() (*store.Tenant, error) { return q.GetTenantByDomain(ctx, host) })
		if err != nil {
			return nil, "", err
		}
		if t != nil {
			return t, path, nil
		}
	}
	if r.FallbackSlug != "" {
		t, err := r.lookup("slug:"+r.FallbackSlug, func() (*store.Tenant, error) { return q.GetTenantBySlug(ctx, r.FallbackSlug) })
		if err != nil {
			return nil, "", err
		}
		if t != nil {
			return t, path, nil
		}
	}
	return nil, path, nil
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
		t, path, err := r.Resolve(req)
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
	r.mu.Lock()
	c, ok := r.origins[t.ID]
	r.mu.Unlock()
	if !ok || r.clock().Sub(c.at) > cacheTTL {
		set := map[string]bool{OriginOf(t.Issuer): true, OriginOf(t.UIURL): true}
		cursor := ""
		for {
			cs, next, err := r.Store.Q().ListClients(ctx, t.ID, store.Page{Limit: 200, Cursor: cursor})
			if err != nil {
				return false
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
		c = cachedOrigins{set: set, at: r.clock()}
		r.mu.Lock()
		r.origins[t.ID] = c
		r.mu.Unlock()
	}
	return c.set[strings.TrimRight(origin, "/")]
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
// with an https issuer, else the base name. A tenant with the "/t/{slug}" prefix
// shares its host with other tenants, thus its cookie names also have the slug.
func CookieName(t *store.Tenant, base string) string {
	if issuerHasPrefix(t.Issuer) {
		base += "_" + t.Slug
	}
	if Secure(t) {
		return "__Host-" + base
	}
	return base
}
