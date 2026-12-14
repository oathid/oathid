// Package tenant keeps the configuration of each tenant and finds the tenant of each
// public request.
package tenant

import (
	"context"
	"net/http"
	"net/url"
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

// Resolver finds the tenant of a public request: first from the host, then from the
// "/t/{slug}" prefix of the path. If FallbackSlug is set, a request that matches no
// tenant gets that tenant (dev only).
type Resolver struct {
	Store        *store.Store
	FallbackSlug string

	mu      sync.Mutex
	byKey   map[string]cached
	origins map[string]cachedOrigins
	apps    map[string]cachedApps
}

type cached struct {
	t  *store.Tenant
	at time.Time
}

type cachedOrigins struct {
	set map[string]bool
	at  time.Time
}

const cacheTTL = 10 * time.Second

// NewResolver makes a resolver.
func NewResolver(s *store.Store, fallbackSlug string) *Resolver {
	return &Resolver{Store: s, FallbackSlug: fallbackSlug, byKey: map[string]cached{}, origins: map[string]cachedOrigins{},
		apps: map[string]cachedApps{}}
}

// Invalidate removes all cached tenants, origins and native apps.
func (r *Resolver) Invalidate() {
	r.mu.Lock()
	r.byKey = map[string]cached{}
	r.origins = map[string]cachedOrigins{}
	r.apps = map[string]cachedApps{}
	r.mu.Unlock()
}

func (r *Resolver) lookup(ctx context.Context, key string, load func() (*store.Tenant, error)) (*store.Tenant, error) {
	r.mu.Lock()
	c, ok := r.byKey[key]
	r.mu.Unlock()
	if ok && time.Since(c.at) < cacheTTL {
		return c.t, nil
	}
	t, err := load()
	if err != nil && err != store.ErrNotFound {
		return nil, err
	}
	r.mu.Lock()
	r.byKey[key] = cached{t: t, at: time.Now()}
	r.mu.Unlock()
	return t, nil
}

// Resolve finds the tenant of the request. It returns the tenant and the path
// without the "/t/{slug}" prefix.
func (r *Resolver) Resolve(req *http.Request) (*store.Tenant, string, error) {
	ctx := req.Context()
	q := r.Store.Q()
	host := strings.ToLower(req.Host)
	path := req.URL.Path
	if strings.HasPrefix(path, "/t/") {
		rest := strings.TrimPrefix(path, "/t/")
		slug, tail, _ := strings.Cut(rest, "/")
		t, err := r.lookup(ctx, "slug:"+slug, func() (*store.Tenant, error) { return q.GetTenantBySlug(ctx, slug) })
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
	t, err := r.lookup(ctx, "host:"+host, func() (*store.Tenant, error) { return q.GetTenantByDomain(ctx, host) })
	if err != nil {
		return nil, "", err
	}
	if t != nil {
		return t, path, nil
	}
	if r.FallbackSlug != "" {
		t, err := r.lookup(ctx, "slug:"+r.FallbackSlug, func() (*store.Tenant, error) { return q.GetTenantBySlug(ctx, r.FallbackSlug) })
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
	if !ok || time.Since(c.at) > cacheTTL {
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
		c = cachedOrigins{set: set, at: time.Now()}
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
