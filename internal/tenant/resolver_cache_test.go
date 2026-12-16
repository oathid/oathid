package tenant

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/hostname"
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

// newTestResolver makes a resolver with a fake clock. The clock moves only when the
// test moves it: thus a slow test run does not make entries expire.
func newTestResolver(s *store.Store) (*Resolver, *fakeClock) {
	r := NewResolver(s, "")
	clk := &fakeClock{t: time.Now()}
	r.SetClock(clk.now)
	return r, clk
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
	return len(r.byKey), len(r.misses) + len(r.oldMisses)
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
	if got, err := resolve(r, "LOCALHOST:8000", "/v1/flows"); err != nil || got == nil || got.Slug != DevSlug {
		t.Fatalf("dev tenant with an uppercase host: %v %v", got, err)
	}
}

// refused are slugs and hosts that the Admin API cannot give to a tenant.
var (
	refusedSlugs = []string{"a", "A1", "-ab", "ab_c", "ab.c", strings.Repeat("a", 64), strings.Repeat("b", 4000)}
	refusedHosts = []string{"", "a b", "a/b", "user@a.example", "a.example?x", "a#b", ":8000", "a%c3%bcb",
		"[fe80::1%25en0]:8443", strings.Repeat("h", 254), strings.Repeat("h", 4000) + ".example"}
)

// TestResolverRefusedKeysMakeNoQuery: a slug or a host that is not valid gets no
// query and no cache entry. The store of the resolver is closed, thus each query
// gives an error.
func TestResolverRefusedKeysMakeNoQuery(t *testing.T) {
	s := storetest.New(t)
	r, _ := newTestResolver(s)
	s.Close()
	if _, err := resolve(r, "unknown.example", "/v1/flows"); err == nil {
		t.Fatal("a valid host does not make a query: the test cannot see a query")
	}
	if _, err := resolve(r, "id.example.net", "/t/unknown/v1/flows"); err == nil {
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
		if len(h) <= hostname.MaxInput && len(h) > 253 {
			continue // the package hostname applies the rule of 253 bytes
		}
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
	r, _ := newTestResolver(e.s)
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
	if hits != hits0 || misses < maxMisses/2 || misses > maxMisses {
		t.Fatalf("cache after unknown keys: %d tenants, %d misses, want %d and %d to %d", hits, misses, hits0, maxMisses/2, maxMisses)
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
	r, clk := newTestResolver(e.s)
	if got, err := resolve(r, "id.example.net", "/t/newco/v1/flows"); got != nil || err != nil {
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
	if _, err := resolve(r, "id.example.net", "/t/newco2/v1/flows"); err != nil {
		t.Fatal(err)
	}
	e.create(t, &store.Tenant{Slug: "newco2", Name: "NewCo 2", Issuer: "https://id.example.net/t/newco2", UIURL: "https://id.example.net/t/newco2"})
	r.Invalidate()
	if got, err := resolve(r, "id.example.net", "/t/newco2/v1/flows"); err != nil || got == nil || got.Slug != "newco2" {
		t.Fatalf("newco2 after Invalidate: %v %v", got, err)
	}
	if got, err := resolve(r, "id.example.net", "/t/newco/v1/flows"); err != nil || got == nil || got.Slug != "newco" {
		t.Fatalf("newco: %v %v", got, err)
	}
}

// TestResolverSweep: a lookup after cacheTTL removes the expired entries of the
// tenants, the misses, the origins and the native apps.
func TestResolverSweep(t *testing.T) {
	e := newCacheEnv(t)
	r, clk := newTestResolver(e.s)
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
	hits, misses := r.sizes()
	r.mu.Lock()
	origins, apps := len(r.origins), len(r.apps)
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
	r, _ := newTestResolver(e.s)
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

// TestResolverFullMissSet: the set of misses is full. A new key goes in, and a key
// that the request added stays. Thus a new slug and host cost 2 loads, and the same
// request again costs 0. A key without a pair changes the parity of the count each
// 100 requests: thus the change of the halves occurs after the slug and also after
// the host.
func TestResolverFullMissSet(t *testing.T) {
	e := newCacheEnv(t)
	r, _ := newTestResolver(e.s)
	for i := range 2 * maxMisses {
		if _, err := resolve(r, fmt.Sprintf("x%d.unknown.example", i), "/v1/flows"); err != nil {
			t.Fatal(err)
		}
	}
	if _, misses := r.sizes(); misses < maxMisses/2 {
		t.Fatalf("%d misses, want a full set", misses)
	}
	for i := range 3 * maxMisses {
		if i%100 == 99 {
			if _, err := resolve(r, fmt.Sprintf("p%d.unknown.example", i), "/v1/flows"); err != nil {
				t.Fatal(err)
			}
		}
		host, path := fmt.Sprintf("n%d.unknown.example", i), fmt.Sprintf("/t/new-%d/v1/flows", i)
		before := r.Loads()
		if got, err := resolve(r, host, path); got != nil || err != nil {
			t.Fatalf("new key: %v %v", got, err)
		}
		if n := r.Loads() - before; n != 2 {
			t.Fatalf("request %d: a new slug and host made %d loads, want 2", i, n)
		}
		before = r.Loads()
		if _, err := resolve(r, host, path); err != nil {
			t.Fatal(err)
		}
		if n := r.Loads() - before; n != 0 {
			t.Fatalf("request %d: the same request made %d loads, want 0", i, n)
		}
	}
	if _, misses := r.sizes(); misses > maxMisses {
		t.Fatalf("%d misses, want %d or fewer", misses, maxMisses)
	}
}

// TestResolverHitReloads: a tenant in the cache loads again after cacheTTL, without
// Invalidate.
func TestResolverHitReloads(t *testing.T) {
	e := newCacheEnv(t)
	r, clk := newTestResolver(e.s)
	known(t, r)
	if _, err := e.s.Pool().Exec(context.Background(), `UPDATE tenants SET name = 'Acme 2' WHERE slug = 'acme'`); err != nil {
		t.Fatal(err)
	}
	before := r.Loads()
	if got, _ := resolve(r, "id.example.net", "/t/acme/v1/flows"); got == nil || got.Name != "Acme" || r.Loads() != before {
		t.Fatalf("acme in the time of the cache: %v, %d loads", got, r.Loads()-before)
	}
	clk.add(cacheTTL)
	if got, err := resolve(r, "id.example.net", "/t/acme/v1/flows"); err != nil || got == nil || got.Name != "Acme 2" || r.Loads() != before+1 {
		t.Fatalf("acme after the time of the cache: %v %v, %d loads", got, err, r.Loads()-before)
	}
}

// holdLoad stops the first load that gets to stage until the test calls release.
// The cleanup of the test also calls release: a failed test does not leave the load.
func holdLoad(t *testing.T, stage string) (stopped chan struct{}, release func()) {
	t.Helper()
	stopped, released := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	var rel sync.Once
	release = func() { rel.Do(func() { close(released) }) }
	h := func(s string) {
		// Only the first load waits. The other loads do not wait for it.
		if s == stage && first.CompareAndSwap(false, true) {
			close(stopped)
			<-released
		}
	}
	testHook.Store(&h)
	t.Cleanup(func() {
		release()
		testHook.Store(nil)
	})
	return stopped, release
}

// TestResolverLoadBeforeInvalidate: a load starts, the data changes, and Invalidate
// runs. Then the load ends. The load does not write its expired result to the cache.
func TestResolverLoadBeforeInvalidate(t *testing.T) {
	ctx := context.Background()
	newOrigin, appID := "https://new.example", "ABCDE12345.com.example.app"
	for _, c := range []struct {
		name   string
		stage  string
		call   func(r *Resolver, dev *store.Tenant) any
		change func(t *testing.T, e *cacheEnv)
		want   func(r *Resolver, dev *store.Tenant) bool
	}{
		{"tenant", "lookup.loaded",
			func(r *Resolver, dev *store.Tenant) any {
				got, _ := resolve(r, "id.example.net", "/t/newco/v1/flows")
				return got
			},
			func(t *testing.T, e *cacheEnv) {
				e.create(t, &store.Tenant{Slug: "newco", Name: "NewCo", Issuer: "https://id.example.net/t/newco", UIURL: "https://id.example.net/t/newco"})
			},
			func(r *Resolver, dev *store.Tenant) bool {
				got, _ := resolve(r, "id.example.net", "/t/newco/v1/flows")
				return got != nil
			}},
		{"origins", "origins.loaded",
			func(r *Resolver, dev *store.Tenant) any { return r.AllowedOrigin(ctx, dev, newOrigin) },
			func(t *testing.T, e *cacheEnv) {
				e.updateDevClient(t, func(c *store.Client) { c.AllowedOrigins = append(c.AllowedOrigins, newOrigin) })
			},
			func(r *Resolver, dev *store.Tenant) bool { return r.AllowedOrigin(ctx, dev, newOrigin) }},
		{"native apps", "apps.loaded",
			func(r *Resolver, dev *store.Tenant) any { a, _ := r.NativeApps(ctx, dev); return a },
			func(t *testing.T, e *cacheEnv) {
				e.updateDevClient(t, func(c *store.Client) { c.IOSAppIDs = []string{appID} })
			},
			func(r *Resolver, dev *store.Tenant) bool {
				a, _ := r.NativeApps(ctx, dev)
				return len(a.IOSAppIDs) == 1
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newCacheEnv(t)
			r, _ := newTestResolver(e.s)
			dev, err := resolve(r, "localhost:8000", "/v1/flows")
			if err != nil || dev == nil {
				t.Fatalf("dev tenant: %v %v", dev, err)
			}
			stopped, release := holdLoad(t, c.stage)
			done := make(chan any, 1)
			go func() { done <- c.call(r, dev) }()
			<-stopped
			c.change(t, e)
			r.Invalidate()
			release()
			<-done
			if !c.want(r, dev) {
				t.Fatal("the cache has the result of the load before Invalidate")
			}
		})
	}
}

// updateDevClient changes the sample client of the dev tenant.
func (e *cacheEnv) updateDevClient(t *testing.T, change func(c *store.Client)) {
	t.Helper()
	ctx := context.Background()
	dev, err := e.s.Q().GetTenantBySlug(ctx, DevSlug)
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.s.Q().GetClient(ctx, dev.ID, DevClientID)
	if err != nil {
		t.Fatal(err)
	}
	change(c)
	if err := e.s.Q().UpdateClient(ctx, c, c.Version); err != nil {
		t.Fatal(err)
	}
}

// inFlight counts the goroutines that wait in Resolver.share for a load.
func inFlight() int {
	buf := make([]byte, 8<<20)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "tenant.(*Resolver).share(")
}

// TestResolverOneLoadForConcurrentCalls: concurrent calls for one key wait for one
// load. The first load stops until all calls wait for it.
func TestResolverOneLoadForConcurrentCalls(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		stage string
		call  func(r *Resolver, dev *store.Tenant)
	}{
		{"tenant", "lookup.loaded", func(r *Resolver, dev *store.Tenant) { _, _ = resolve(r, "id.example.net", "/t/acme/v1/flows") }},
		{"origins", "origins.loaded", func(r *Resolver, dev *store.Tenant) { r.AllowedOrigin(ctx, dev, "https://flight.example") }},
		{"native apps", "apps.loaded", func(r *Resolver, dev *store.Tenant) { _, _ = r.NativeApps(ctx, dev) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newCacheEnv(t)
			r, _ := newTestResolver(e.s)
			dev, err := resolve(r, "localhost:8000", "/v1/flows")
			if err != nil || dev == nil {
				t.Fatalf("dev tenant: %v %v", dev, err)
			}
			stopped, release := holdLoad(t, c.stage)
			before := r.Loads()
			const n = 8
			var wg sync.WaitGroup
			for range n {
				wg.Add(1)
				go func() {
					defer wg.Done()
					c.call(r, dev)
				}()
			}
			<-stopped
			deadline := time.Now().Add(10 * time.Second)
			for inFlight() < n && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			waiting := inFlight()
			release()
			wg.Wait()
			if waiting < n {
				t.Fatalf("%d of %d calls wait for the load", waiting, n)
			}
			if got := r.Loads() - before; got != 1 {
				t.Fatalf("%d concurrent calls made %d loads, want 1", n, got)
			}
		})
	}
}

// TestMiddlewareNoTenant: for a request with the context of WithNoTenant, Middleware
// gives not_found and does not resolve again. The store is closed, thus a lookup
// gives an error.
func TestMiddlewareNoTenant(t *testing.T) {
	s := storetest.New(t)
	r, _ := newTestResolver(s)
	s.Close()
	h := r.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the request got a tenant") }))
	req := httptest.NewRequest(http.MethodGet, "http://placeholder/t/unknown/v1/flows", nil)
	req.Host = "unknown.example"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req.WithContext(WithNoTenant(req.Context())))
	if rec.Code != http.StatusNotFound || r.Loads() != 0 {
		t.Fatalf("status %d, %d loads, want 404 and 0", rec.Code, r.Loads())
	}
}

// TestResolverLoadAfterCancel: the request that started a load stops before the
// query. The request gets the error of its context. The load continues, because
// other requests can wait for it, and it writes the tenant to the cache.
func TestResolverLoadAfterCancel(t *testing.T) {
	e := newCacheEnv(t)
	r, _ := newTestResolver(e.s)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := func(s string) {
		if s == "lookup.load" {
			cancel()
		}
	}
	testHook.Store(&h)
	t.Cleanup(func() { testHook.Store(nil) })
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://placeholder/t/acme/v1/flows", nil)
	before := r.Loads()
	if got, _, err := r.Resolve(req); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("the stopped request: %v %v, want the error of its context", got, err)
	}
	testHook.Store(nil)
	// The load continues: this request waits for it or reads the cache.
	if got, err := resolve(r, "id.example.net", "/t/acme/v1/flows"); err != nil || got == nil || got.Slug != "acme" || r.Loads() != before+1 {
		t.Fatalf("acme after the stopped request: %v %v, %d loads, want acme and 1 load", got, err, r.Loads()-before)
	}
}

// TestResolverNewLoadAfterInvalidate: a load before Invalidate is held. A request
// after Invalidate does not wait for that load: it makes a new load and gets the new
// tenant.
func TestResolverNewLoadAfterInvalidate(t *testing.T) {
	e := newCacheEnv(t)
	r, _ := newTestResolver(e.s)
	stopped, release := holdLoad(t, "lookup.loaded")
	first := make(chan *store.Tenant, 1)
	go func() {
		got, _ := resolve(r, "id.example.net", "/t/newco/v1/flows")
		first <- got
	}()
	<-stopped
	e.create(t, &store.Tenant{Slug: "newco", Name: "NewCo", Issuer: "https://id.example.net/t/newco", UIURL: "https://id.example.net/t/newco"})
	r.Invalidate()
	second := make(chan *store.Tenant, 1)
	go func() {
		got, _ := resolve(r, "id.example.net", "/t/newco/v1/flows")
		second <- got
	}()
	select {
	case got := <-second:
		if got == nil || got.Slug != "newco" {
			t.Fatalf("request after Invalidate: %v, want newco", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the request after Invalidate waits for the load before Invalidate")
	}
	release()
	if got := <-first; got != nil {
		t.Fatalf("the load before Invalidate: %v, want no tenant", got)
	}
}

// TestResolverSweepOncePerTTL: the sweep runs at most one time in each cacheTTL. An
// entry that expires after a sweep stays until the next sweep.
func TestResolverSweepOncePerTTL(t *testing.T) {
	e := newCacheEnv(t)
	r, clk := newTestResolver(e.s)
	miss := func(name string) {
		t.Helper()
		if _, err := resolve(r, name+".unknown.example", "/v1/flows"); err != nil {
			t.Fatal(err)
		}
	}
	has := func(name string) bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		k := "host:" + name + ".unknown.example"
		_, a := r.misses[k]
		_, b := r.oldMisses[k]
		return a || b
	}
	miss("x1") // The first write sweeps.
	clk.add(cacheTTL / 2)
	miss("x2")
	clk.add(cacheTTL / 2)
	miss("x3") // A sweep: x1 expired.
	if has("x1") || !has("x2") {
		t.Fatalf("after the second sweep: x1 %v, x2 %v, want false and true", has("x1"), has("x2"))
	}
	clk.add(cacheTTL * 6 / 10)
	miss("x4") // No sweep: the last sweep is 0.6 cacheTTL before.
	if !has("x2") {
		t.Fatal("x2 expired, and a sweep ran before cacheTTL")
	}
	clk.add(cacheTTL * 4 / 10)
	miss("x5") // A sweep.
	if has("x2") || has("x3") || !has("x4") {
		t.Fatalf("after the third sweep: x2 %v, x3 %v, x4 %v", has("x2"), has("x3"), has("x4"))
	}
}

// holdPool takes each connection of the pool of the store. A query then waits for a
// connection. The cleanup of the test gives the connections back.
func holdPool(t *testing.T, s *store.Store) {
	t.Helper()
	pool := s.Pool()
	var conns []interface{ Release() }
	for range int(pool.Config().MaxConns) {
		c, err := pool.Acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	t.Cleanup(func() {
		for _, c := range conns {
			c.Release()
		}
	})
}

// TestResolverWaitersLeave: the pool has no free connection, thus a load waits. A
// request that stops returns immediately with the error of its context, also while
// the load continues. A load fails after loadTimeout.
func TestResolverWaitersLeave(t *testing.T) {
	for _, c := range []struct {
		name string
		call func(ctx context.Context, r *Resolver, dev *store.Tenant) error
	}{
		{"tenant", func(ctx context.Context, r *Resolver, dev *store.Tenant) error {
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://placeholder/t/waiter/v1/flows", nil)
			_, _, err := r.Resolve(req)
			return err
		}},
		{"origins", func(ctx context.Context, r *Resolver, dev *store.Tenant) error {
			_, err := r.allowedOrigins(ctx, dev)
			return err
		}},
		{"native apps", func(ctx context.Context, r *Resolver, dev *store.Tenant) error {
			_, err := r.NativeApps(ctx, dev)
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newCacheEnv(t)
			r, _ := newTestResolver(e.s)
			dev, err := resolve(r, "localhost:8000", "/v1/flows")
			if err != nil || dev == nil {
				t.Fatalf("dev tenant: %v %v", dev, err)
			}
			holdPool(t, e.s)
			ctx, cancel := context.WithCancel(context.Background())
			before := r.Loads()
			done := make(chan error, 1)
			go func() { done <- c.call(ctx, r, dev) }()
			for r.Loads() == before {
				time.Sleep(time.Millisecond)
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("the stopped request: %v, want the error of its context", err)
			}
			start := time.Now()
			if err := c.call(context.Background(), r, dev); err == nil {
				t.Fatal("a load without a connection did not fail")
			}
			// loadTimeout is 2 seconds: the bound has a margin of 2 seconds.
			if d := time.Since(start); d > 4*time.Second {
				t.Fatalf("a load without a connection failed after %s, want about 2s", d)
			}
		})
	}
}
