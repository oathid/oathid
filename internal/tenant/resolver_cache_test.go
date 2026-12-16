package tenant

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// fakeClock is a clock that a test moves.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// resolve resolves a request for the host and the path.
func resolve(r *Resolver, host, path string) (*store.Tenant, error) {
	req := httptest.NewRequest(http.MethodGet, "http://placeholder"+path, nil)
	req.Host = host
	t, _, err := r.Resolve(req)
	return t, err
}

// sizes returns the number of tenants and of keys without a tenant in the cache.
func (r *Resolver) sizes() (hits, misses int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byKey), len(r.misses)
}

// cacheEnv is a database with the dev tenant (host localhost:8000) and the tenant
// acme (path /t/acme).
type cacheEnv struct {
	s  *store.Store
	km *keys.Manager
}

func newCacheEnv(t *testing.T) *cacheEnv {
	t.Helper()
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	ctx := context.Background()
	if err := SeedDev(ctx, s, km, ""); err != nil {
		t.Fatal(err)
	}
	e := &cacheEnv{s: s, km: km}
	e.create(t, &store.Tenant{Slug: "acme", Name: "Acme", Issuer: "https://id.example.net/t/acme", UIURL: "https://id.example.net/t/acme"})
	return e
}

func (e *cacheEnv) create(t *testing.T, tn *store.Tenant) {
	t.Helper()
	ctx := context.Background()
	if err := e.s.Tx(ctx, func(q *store.Q) error { return Create(ctx, q, e.km, tn) }); err != nil {
		t.Fatal(err)
	}
}

// known does a check that the dev tenant and acme resolve.
func known(t *testing.T, r *Resolver) {
	t.Helper()
	if got, err := resolve(r, "localhost:8000", "/v1/flows"); err != nil || got == nil || got.Slug != DevSlug {
		t.Fatalf("dev tenant: %v %v", got, err)
	}
	if got, err := resolve(r, "id.example.net", "/t/acme/oauth2/jwks"); err != nil || got == nil || got.Slug != "acme" {
		t.Fatalf("tenant acme: %v %v", got, err)
	}
}

// refused are slugs and hosts that the Admin API cannot give to a tenant.
var (
	refusedSlugs = []string{"a", "A1", "-ab", "ab_c", "ab.c", strings.Repeat("a", 64), strings.Repeat("b", 4000)}
	refusedHosts = []string{"", "a b", "a/b", "user@a.example", "a.example?x", "a#b", strings.Repeat("h", 254),
		strings.Repeat("h", 4000) + ".example"}
)

// TestResolverRefusedKeysMakeNoQuery: a slug or a host that is not valid gets no
// query and no cache entry. The store of the resolver is closed, thus each query
// gives an error.
func TestResolverRefusedKeysMakeNoQuery(t *testing.T) {
	s := storetest.New(t)
	r := NewResolver(s, "")
	s.Close()
	if _, err := resolve(r, "unknown.example", "/v1/flows"); err == nil {
		t.Fatal("a valid host does not make a query: the test cannot see a query")
	}
	if _, err := resolve(r, "", "/t/unknown/v1/flows"); err == nil {
		t.Fatal("a valid slug does not make a query: the test cannot see a query")
	}
	for _, slug := range refusedSlugs {
		for _, host := range refusedHosts {
			got, err := resolve(r, host, "/t/"+slug+"/v1/flows")
			if got != nil || err != nil {
				t.Fatalf("slug %.20q, host %.20q: %v %v, want no tenant and no query", slug, host, got, err)
			}
		}
	}
	if hits, misses := r.sizes(); hits != 0 || misses != 0 {
		t.Fatalf("cache after refused keys: %d tenants, %d misses, want 0", hits, misses)
	}
}

// TestResolverValidKeys: the rules of the resolver agree with the tenants of the
// Admin API.
func TestResolverValidKeys(t *testing.T) {
	for _, s := range []string{"ab", "dev", "acme-1", "0a", strings.Repeat("a", 63)} {
		if !ValidSlug(s) {
			t.Errorf("slug %q is not valid", s)
		}
	}
	for _, s := range refusedSlugs {
		if ValidSlug(s) {
			t.Errorf("slug %.20q is valid", s)
		}
	}
	for _, h := range []string{"localhost:8000", "id.example.net", "[::1]:8443", "127.0.0.1", strings.Repeat("h", 253)} {
		if !ValidDomain(h) {
			t.Errorf("host %.20q is not valid", h)
		}
	}
	for _, h := range refusedHosts {
		if ValidDomain(h) {
			t.Errorf("host %.20q is valid", h)
		}
	}
}

// TestResolverCacheBounds: many requests for unknown hosts and slugs do not grow the
// cache past maxMisses, and refused keys do not grow it at all. The heap stays in a
// margin, and the known tenants resolve.
func TestResolverCacheBounds(t *testing.T) {
	e := newCacheEnv(t)
	r := NewResolver(e.s, "")
	h := r.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	serve := func(host, path string) {
		req := httptest.NewRequest(http.MethodGet, "http://placeholder"+path, nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%.30s %.30s: status %d, want 404", host, path, rec.Code)
		}
	}
	known(t, r)
	hits0, _ := r.sizes()

	// Valid keys without a tenant: at most maxMisses entries.
	for i := range 3 * maxMisses {
		serve(fmt.Sprintf("x%d.unknown.example", i), fmt.Sprintf("/t/unknown-%d/v1/flows", i))
	}
	hits, misses := r.sizes()
	if hits != hits0 || misses != maxMisses {
		t.Fatalf("cache after unknown keys: %d tenants, %d misses, want %d and %d", hits, misses, hits0, maxMisses)
	}

	// Refused keys of 4 KB: no entry and a small heap growth.
	pad := strings.Repeat("a", 4000)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	const n = 2000
	for i := range n {
		serve(fmt.Sprintf("x%d-%s.invalid", i, pad), fmt.Sprintf("/t/%s%d/v1/flows", pad, i))
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	growth := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("%d requests with refused keys: heap growth %d KiB", n, growth/1024)
	if h2, m2 := r.sizes(); h2 != hits || m2 != misses {
		t.Fatalf("cache after refused keys: %d tenants, %d misses, want %d and %d", h2, m2, hits, misses)
	}
	// Before the limits, the same requests kept about 8 MiB.
	if growth > 1<<20 {
		t.Fatalf("heap growth %d KiB after %d requests, want 1024 KiB or less", growth/1024, n)
	}
	known(t, r)
}

// TestResolverMissBecomesTenant: a key without a tenant gets a tenant after the
// lookup. It resolves without a restart: immediately after Invalidate (the Admin API
// calls it), and after cacheTTL in a different process.
func TestResolverMissBecomesTenant(t *testing.T) {
	e := newCacheEnv(t)
	clk := &fakeClock{t: time.Now()}
	r := NewResolver(e.s, "")
	r.clock = clk.now
	if got, err := resolve(r, "", "/t/newco/v1/flows"); got != nil || err != nil {
		t.Fatalf("newco before the tenant: %v %v", got, err)
	}
	if got, err := resolve(r, "hostco.example.net", "/v1/flows"); got != nil || err != nil {
		t.Fatalf("hostco before the tenant: %v %v", got, err)
	}
	e.create(t, &store.Tenant{Slug: "newco", Name: "NewCo", Issuer: "https://id.example.net/t/newco", UIURL: "https://id.example.net/t/newco"})
	domain := "hostco.example.net"
	e.create(t, &store.Tenant{Slug: "hostco", Name: "HostCo", Domain: &domain, Issuer: "https://hostco.example.net", UIURL: "https://hostco.example.net"})

	// In the time of the cache, the miss stays. After the time, the tenant resolves.
	if got, _ := resolve(r, "hostco.example.net", "/v1/flows"); got != nil {
		t.Fatalf("hostco in the time of the cache: %v", got)
	}
	clk.add(cacheTTL)
	if got, err := resolve(r, "hostco.example.net", "/v1/flows"); err != nil || got == nil || got.Slug != "hostco" {
		t.Fatalf("hostco after the time of the cache: %v %v", got, err)
	}
	// Invalidate removes the misses.
	if _, err := resolve(r, "", "/t/newco2/v1/flows"); err != nil {
		t.Fatal(err)
	}
	e.create(t, &store.Tenant{Slug: "newco2", Name: "NewCo 2", Issuer: "https://id.example.net/t/newco2", UIURL: "https://id.example.net/t/newco2"})
	r.Invalidate()
	if got, err := resolve(r, "", "/t/newco2/v1/flows"); err != nil || got == nil || got.Slug != "newco2" {
		t.Fatalf("newco2 after Invalidate: %v %v", got, err)
	}
	if got, err := resolve(r, "", "/t/newco/v1/flows"); err != nil || got == nil || got.Slug != "newco" {
		t.Fatalf("newco: %v %v", got, err)
	}
}

// TestResolverSweep: a lookup after cacheTTL removes the expired entries of the
// tenants, the misses, the origins and the native apps.
func TestResolverSweep(t *testing.T) {
	e := newCacheEnv(t)
	clk := &fakeClock{t: time.Now()}
	r := NewResolver(e.s, "")
	r.clock = clk.now
	known(t, r)
	for i := range 10 {
		if _, err := resolve(r, fmt.Sprintf("x%d.unknown.example", i), "/v1/flows"); err != nil {
			t.Fatal(err)
		}
	}
	dev, err := resolve(r, "localhost:8000", "/v1/flows")
	if err != nil {
		t.Fatal(err)
	}
	r.AllowedOrigin(context.Background(), dev, "http://localhost:3001")
	if _, err := r.NativeApps(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if hits, misses := r.sizes(); hits == 0 || misses != 10 || len(r.origins) != 1 || len(r.apps) != 1 {
		t.Fatalf("cache before the sweep: %d tenants, %d misses, %d origins, %d apps", hits, misses, len(r.origins), len(r.apps))
	}
	clk.add(cacheTTL)
	if _, err := resolve(r, "after.unknown.example", "/v1/flows"); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	hits, misses, origins, apps := len(r.byKey), len(r.misses), len(r.origins), len(r.apps)
	r.mu.Unlock()
	if hits != 0 || misses != 1 || origins != 0 || apps != 0 {
		t.Fatalf("cache after the sweep: %d tenants, %d misses, %d origins, %d apps, want 0, 1, 0, 0", hits, misses, origins, apps)
	}
	known(t, r)
}

// TestResolverConcurrent: many goroutines resolve known, unknown and refused keys,
// and one goroutine calls Invalidate. Each known tenant resolves each time, and the
// cache stays in its limits. Run it with -race.
func TestResolverConcurrent(t *testing.T) {
	e := newCacheEnv(t)
	r := NewResolver(e.s, "")
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
				r.Invalidate()
			}
		}
	}()
	errs := make(chan error, 16)
	var workers sync.WaitGroup
	for g := range 16 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range 200 {
				var host, path, want string
				switch i % 4 {
				case 0:
					host, path, want = "localhost:8000", "/v1/flows", DevSlug
				case 1:
					host, path, want = "id.example.net", "/t/acme/v1/flows", "acme"
				case 2:
					host, path = fmt.Sprintf("g%d-%d.unknown.example", g, i), fmt.Sprintf("/t/unknown-%d-%d/v1/flows", g, i)
				default:
					host, path = refusedHosts[i%len(refusedHosts)], "/t/"+refusedSlugs[i%len(refusedSlugs)]+"/v1/flows"
				}
				got, err := resolve(r, host, path)
				if err != nil || (want != "" && (got == nil || got.Slug != want)) || (want == "" && got != nil) {
					errs <- fmt.Errorf("%.20s %.30s: %v %v, want %q", host, path, got, err, want)
					return
				}
			}
		}()
	}
	workers.Wait()
	close(stop)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if _, misses := r.sizes(); misses > maxMisses {
		t.Fatalf("%d misses, want %d or fewer", misses, maxMisses)
	}
	known(t, r)
}
