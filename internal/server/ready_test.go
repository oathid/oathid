package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"

	extkeys "github.com/oathid/oathid/ext/keys"
	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/keys/keystest"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
	"github.com/oathid/oathid/migrations"
	"github.com/oathid/oathid/module"
)

// readyBody is the body of the readiness endpoint.
type readyBody struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks"`
}

// getReady sends GET /health/ready to h and returns the status and the body.
func getReady(t *testing.T, h http.Handler) (int, readyBody) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	var b readyBody
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Errorf("body %q: %v", w.Body.String(), err)
	}
	return w.Code, b
}

// readyTimeoutCount returns the value of oathid_ready_check_timeouts_total.
func readyTimeoutCount(t *testing.T) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "oathid_ready_check_timeouts_total" && len(mf.GetMetric()) == 1 {
			return mf.GetMetric()[0].GetCounter().GetValue()
		}
	}
	t.Fatal("no metric oathid_ready_check_timeouts_total")
	return 0
}

// fakeClock is a clock that moves only when a test moves it.
type fakeClock struct{ ns atomic.Int64 }

func newFakeClock() *fakeClock {
	c := &fakeClock{}
	c.ns.Store(time.Unix(1_000_000, 0).UnixNano())
	return c
}

func (c *fakeClock) now() time.Time      { return time.Unix(0, c.ns.Load()) }
func (c *fakeClock) add(d time.Duration) { c.ns.Add(int64(d)) }

// okResult returns a result with the status 200 and each check ok.
func okResult() readyResult {
	return readyResult{status: http.StatusOK,
		checks: map[string]string{itemDatabase: checkOK, itemMigrations: checkOK, itemKeys: checkOK}}
}

// testReadiness returns a readiness with the clock c and the check fn. A request waits
// for a maximum of wait.
func testReadiness(c *fakeClock, wait time.Duration, fn func(ctx context.Context, step func(string)) readyResult) *readiness {
	return &readiness{ttl: time.Second, wait: wait, checkTimeout: time.Minute, grace: readyCheckGrace, now: c.now, check: fn}
}

// TestReadyConstantQueries makes sure that the cost of the readiness endpoint does not
// depend on the number of tenants or on the number of requests. 400 concurrent
// requests on the two listeners make one check (one health.ready span), and the check
// makes one query, with 1 tenant and with 501 tenants. The store makes a db.query span
// for each query in a trace: the test counts these spans.
func TestReadyConstantQueries(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		_ = tp.Shutdown(context.Background())
	})
	spans := func(name string) int {
		n := 0
		for _, sp := range rec.Ended() {
			if sp.Name() == name {
				n++
			}
		}
		return n
	}
	for _, tenants := range []int{1, 501} {
		ctx := context.Background()
		s := storetest.New(t)
		if _, err := s.Pool().Exec(ctx, `INSERT INTO tenants (id, slug, name, issuer, issuer_host, ui_url)
			SELECT 'ten_x' || n, 'slug-' || n, 'Tenant ' || n, 'https://t' || n || '.example.com', 't' || n || '.example.com',
				'https://t' || n || '.example.com'
			FROM generate_series(1, $1::int) AS n`, tenants); err != nil {
			t.Fatal(err)
		}
		app, err := New(config.Config{Role: config.RoleAll}, s, keys.NewManager(s, storetest.MasterKey(t)))
		if err != nil {
			t.Fatal(err)
		}
		// All requests of the test are in one validity interval.
		app.ready.ttl = time.Hour
		queries, checks := spans("db.query"), spans("health.ready")
		handlers := []http.Handler{app.PublicHandler(), app.AdminHandler()}
		var wg sync.WaitGroup
		var failed atomic.Int32
		for i := range 400 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				w := httptest.NewRecorder()
				handlers[i%2].ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
				if w.Code != http.StatusOK {
					failed.Add(1)
				}
			}()
		}
		wg.Wait()
		if n := failed.Load(); n > 0 {
			t.Fatalf("%d tenants: %d requests did not get the status 200", tenants, n)
		}
		if got := spans("health.ready") - checks; got != 1 {
			t.Fatalf("%d tenants: %d checks, want 1", tenants, got)
		}
		if got := spans("db.query") - queries; got != 1 {
			t.Fatalf("%d tenants: 400 requests made %d queries, want 1", tenants, got)
		}
		code, body := getReady(t, app.PublicHandler())
		if code != http.StatusOK || body.Status != "ok" || len(body.Checks) != 3 || body.Checks["database"] != "ok" ||
			body.Checks["migrations"] != "ok" || body.Checks["keys"] != "ok" {
			t.Fatalf("readiness: %d %+v", code, body)
		}
	}
}

// TestReadyKeys makes sure of the check keys:
//
//   - A key of one tenant that does not decrypt does not change the result.
//   - A key driver of the tenants that does not start makes the process unavailable.
func TestReadyKeys(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	tenants := map[string]string{}
	for _, slug := range []string{"broken", "other"} {
		tn := &store.Tenant{Slug: slug, Name: slug, Issuer: "https://" + slug + ".example.com", UIURL: "https://" + slug + ".example.com"}
		if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, tn) }); err != nil {
			t.Fatal(err)
		}
		tenants[slug] = tn.ID
	}
	check := func(mgr *keys.Manager) readyResult {
		t.Helper()
		r, err := newReadiness(s, mgr)
		if err != nil {
			t.Fatal(err)
		}
		return r.result(ctx)
	}

	// A key of one tenant that does not decrypt.
	if _, err := s.Pool().Exec(ctx, `UPDATE signing_keys SET private_key_enc = 'not a sealed key' WHERE tenant_id = $1`,
		tenants["broken"]); err != nil {
		t.Fatal(err)
	}
	mgr := keys.NewManager(s, storetest.MasterKey(t))
	if err := mgr.StartDrivers(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Current(ctx, tenants["broken"], keys.DefaultAlg); err == nil {
		t.Fatal("the key that does not decrypt gave no error")
	}
	if res := check(mgr); res.status != http.StatusOK || res.checks[itemKeys] != checkOK {
		t.Fatalf("a key of one tenant that does not decrypt: %+v", res)
	}

	// A key driver that the binary does not have.
	if _, err := s.Pool().Exec(ctx, `UPDATE tenants SET settings = jsonb_set(settings, '{modules}', '{"keys.driver": "keys.nothere"}')
		WHERE id = $1`, tenants["other"]); err != nil {
		t.Fatal(err)
	}
	mgr = keys.NewManager(s, storetest.MasterKey(t))
	if err := mgr.StartDrivers(ctx); err != nil {
		t.Fatal(err)
	}
	if res := check(mgr); res.status != http.StatusServiceUnavailable || res.checks[itemKeys] != checkUnavailable ||
		res.checks[itemDatabase] != checkOK {
		t.Fatalf("a key driver that does not start: %+v", res)
	}
}

// TestCheckReadySteps makes sure that checkReady gives each item to step before it
// examines the item.
func TestCheckReadySteps(t *testing.T) {
	s := storetest.New(t)
	var steps []string
	res := checkReady(context.Background(), s, keys.NewManager(s, storetest.MasterKey(t)), store.LatestMigration(),
		func(item string) { steps = append(steps, item) })
	if res.status != http.StatusOK || !slices.Equal(steps, []string{itemDatabase, itemKeys}) {
		t.Fatalf("result %+v, steps %v, want the steps database and keys", res, steps)
	}
}

// TestReadyPreviousSchema makes sure that a database without the last migration of
// the release is not ready: the schema of the previous migration.
func TestReadyPreviousSchema(t *testing.T) {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil || len(names) < 2 {
		t.Fatalf("migration files: %v %v", names, err)
	}
	slices.Sort(names)
	previous, _, _ := strings.Cut(names[len(names)-2], "_")
	s := storetest.NewWith(t, storetest.Options{MigrateTo: previous})
	r, err := newReadiness(s, keys.NewManager(s, storetest.MasterKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	if res := r.result(context.Background()); res.status != http.StatusServiceUnavailable ||
		res.checks[itemDatabase] != checkOK || res.checks[itemMigrations] != checkPending {
		t.Fatalf("the schema of the migration %s: %+v", previous, res)
	}
}

// TestPrepareKeys makes sure that prepareKeys starts the key drivers of the tenants.
// If a driver does not start, the process is unavailable.
func TestPrepareKeys(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	if err := km.CheckMasterKey(ctx); err != nil {
		t.Fatal(err)
	}
	tn := &store.Tenant{Slug: "acme", Name: "acme", Issuer: "https://acme.example.com", UIURL: "https://acme.example.com"}
	if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, tn) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, `UPDATE tenants SET settings = jsonb_set(settings, '{modules}', '{"keys.driver": "keys.nothere"}')
		WHERE id = $1`, tn.ID); err != nil {
		t.Fatal(err)
	}
	km = keys.NewManager(s, storetest.MasterKey(t))
	if err := prepareKeys(ctx, config.Config{Role: config.RoleAll}, s, km); err != nil {
		t.Fatal(err)
	}
	if err := km.ReadyError(); err == nil || !strings.Contains(err.Error(), "keys.nothere") {
		t.Fatalf("ReadyError after the preparation: %v, want the driver keys.nothere", err)
	}
}

// TestRunStopsOnWrongMasterKey makes sure that a process with a master key that does
// not open the canary of the database does not start. The error names the dev master
// key, because the configuration has no key file.
func TestRunStopsOnWrongMasterKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s := storetest.New(t)
	if err := keys.NewManager(s, otherMasterKey(t)).CheckMasterKey(ctx); err != nil {
		t.Fatal(err)
	}
	err := Run(ctx, config.Config{DatabaseURL: databaseURL(t, s), Role: config.RoleAll, Dev: true}, BuildInfo{})
	if !errors.Is(err, keys.ErrMasterKey) || !strings.Contains(err.Error(), "the dev master key") {
		t.Fatalf("Run: %v, want ErrMasterKey that names the dev master key", err)
	}
}

// TestPrepareKeysMasterKeyFile makes sure that the error of a master key from a file
// names OATHID_MASTER_KEY_FILE.
func TestPrepareKeysMasterKeyFile(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	if err := keys.NewManager(s, otherMasterKey(t)).CheckMasterKey(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Role: config.RoleAll, MasterKeyFile: "master.key"}
	err := prepareKeys(ctx, cfg, s, keys.NewManager(s, storetest.MasterKey(t)))
	if !errors.Is(err, keys.ErrMasterKey) || !strings.Contains(err.Error(), "the key of OATHID_MASTER_KEY_FILE") ||
		strings.Contains(err.Error(), "dev") {
		t.Fatalf("prepareKeys: %v, want ErrMasterKey that names the key of OATHID_MASTER_KEY_FILE", err)
	}
}

// TestPrepareKeysOrder makes sure that the check of the master key is before the
// dev seed: a new database gets a canary, and the dev tenant.
func TestPrepareKeysOrder(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	if err := prepareKeys(ctx, config.Config{Role: config.RoleAll, Dev: true}, s, keys.NewManager(s, storetest.MasterKey(t))); err != nil {
		t.Fatalf("prepareKeys on a new database: %v", err)
	}
	var canaries, tenants int
	if err := s.Pool().QueryRow(ctx, `SELECT (SELECT count(*) FROM master_key_canary), (SELECT count(*) FROM tenants)`).
		Scan(&canaries, &tenants); err != nil {
		t.Fatal(err)
	}
	if canaries != 1 || tenants == 0 {
		t.Fatalf("%d canaries and %d tenants, want 1 canary and the dev tenant", canaries, tenants)
	}
}

// TestRunStartsDriverRetries makes sure that Run starts the retries of the key
// drivers after New, and stops them when it returns. Run returns with an error of a
// listener: its context did not end.
func TestRunStartsDriverRetries(t *testing.T) {
	s := storetest.New(t)
	type call struct {
		km  *keys.Manager
		ctx context.Context
	}
	calls := make(chan call, 1)
	prev := retryDrivers
	retryDrivers = func(km *keys.Manager, ctx context.Context) { calls <- call{km, ctx} }
	t.Cleanup(func() { retryDrivers = prev })
	freeAddr := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().String()
	}
	// The admin listener cannot start: this address has a listener.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cfg := config.Config{DatabaseURL: databaseURL(t, s), Role: config.RoleAPI, Dev: true, PublicAddr: freeAddr(),
		AdminAddr: busy.Addr().String()}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := Run(ctx, cfg, BuildInfo{}); err == nil || !strings.Contains(err.Error(), "admin listener") {
		t.Fatalf("Run: %v, want an error of the admin listener", err)
	}
	var got call
	select {
	case got = <-calls:
	default:
		t.Fatal("Run did not start the retries of the key drivers")
	}
	if got.km == nil {
		t.Fatal("the retries got no manager")
	}
	if ctx.Err() != nil || got.ctx.Err() == nil {
		t.Fatalf("the context of the retries did not end when Run returned (test context: %v)", ctx.Err())
	}
}

// TestPrepareKeysLongDriverStart makes sure that prepareKeys starts the key drivers
// before EnsureAll, and returns if the start of the driver of a tenant without keys
// does not end. StartDrivers returns after 10 seconds.
func TestPrepareKeysLongDriverStart(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	if err := km.CheckMasterKey(ctx); err != nil {
		t.Fatal(err)
	}
	tn := &store.Tenant{Slug: "acme", Name: "acme", Issuer: "https://acme.example.com", UIURL: "https://acme.example.com"}
	if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, tn) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, `UPDATE tenants SET settings = jsonb_set(settings, '{modules}', '{"keys.driver": "keys.server_slow"}')
		WHERE id = $1`, tn.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, `DELETE FROM signing_keys WHERE tenant_id = $1`, tn.ID); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	slowRelease.Store(&release)
	t.Cleanup(func() { close(release) })
	done := make(chan error, 1)
	go func() {
		done <- prepareKeys(ctx, config.Config{Role: config.RoleAll}, s, keys.NewManager(s, storetest.MasterKey(t)))
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("prepareKeys did not return in 30 seconds")
	}
}

// slowRelease holds the channel that ends the start of the driver keys.server_slow.
var slowRelease atomic.Pointer[chan struct{}]

func init() {
	module.Register(module.KeyDriverV1, module.Info[extkeys.Driver]{ID: "keys.server_slow", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (extkeys.Driver, error) {
			<-*slowRelease.Load()
			return keystest.New(), nil
		}})
}

// databaseURL returns the URL of the test database of s.
func databaseURL(t *testing.T, s *store.Store) string {
	t.Helper()
	var name string
	if err := s.Pool().QueryRow(context.Background(), `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(storetest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// otherMasterKey returns a random master key.
func otherMasterKey(t *testing.T) *keys.MasterKey {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	mk, err := keys.NewMasterKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return mk
}

// TestReadyDatabaseOutage makes sure that the first check after the validity interval
// tells a database outage. The test closes the pool of the store: each query then
// gives an error.
func TestReadyDatabaseOutage(t *testing.T) {
	s := storetest.New(t)
	app, err := New(config.Config{Role: config.RoleAll}, s, keys.NewManager(s, storetest.MasterKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	clock := newFakeClock()
	app.ready.now = clock.now
	h := app.PublicHandler()
	if code, body := getReady(t, h); code != http.StatusOK || body.Status != "ok" {
		t.Fatalf("before the outage: %d %+v", code, body)
	}
	s.Close()
	if code, _ := getReady(t, h); code != http.StatusOK {
		t.Fatalf("in the validity interval: %d, want the valid result 200", code)
	}
	clock.add(app.ready.ttl)
	code, body := getReady(t, h)
	if code != http.StatusServiceUnavailable || body.Status != "unavailable" || body.Checks["database"] != "unavailable" ||
		body.Checks["migrations"] != "unknown" || body.Checks["keys"] != "unknown" {
		t.Fatalf("after the outage: %d %+v", code, body)
	}
}

// TestReadyMigrationPending makes sure that a database without the last migration of
// the release is not ready.
func TestReadyMigrationPending(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	r := testReadiness(newFakeClock(), time.Second, func(ctx context.Context, step func(string)) readyResult {
		return checkReady(ctx, s, km, "9999_not_applied", step)
	})
	if res := r.result(ctx); res.status != http.StatusServiceUnavailable || res.checks["migrations"] != "pending" ||
		res.checks["database"] != "ok" || res.checks["keys"] != "unknown" {
		t.Fatalf("a migration that is not applied: %+v", res)
	}
}

// TestReadySingleLoad makes sure that concurrent requests after the end of the
// validity interval make one check. A valid result makes no check, also a result with
// the status 503. The interval starts at the start of the check.
func TestReadySingleLoad(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	clock := newFakeClock()
	r := testReadiness(clock, time.Minute, func(context.Context, func(string)) readyResult {
		calls.Add(1)
		<-release
		res := newResult()
		res.checks[itemDatabase] = checkUnavailable
		return res
	})
	var wg sync.WaitGroup
	results := make(chan readyResult, 100)
	for range 100 {
		wg.Add(1)
		go func() { defer wg.Done(); results <- r.result(context.Background()) }()
	}
	// The check of the test ends after each request waits for it.
	deadline := time.Now().Add(10 * time.Second)
	for {
		r.mu.Lock()
		started := r.loading != nil
		r.mu.Unlock()
		if started && calls.Load() == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the check did not start")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	close(results)
	for res := range results {
		if res.status != http.StatusServiceUnavailable || res.checks[itemDatabase] != checkUnavailable {
			t.Fatalf("result %+v", res)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("100 concurrent requests made %d checks, want 1", n)
	}
	// In the validity interval: no check.
	clock.add(r.ttl - time.Millisecond)
	r.result(context.Background())
	if n := calls.Load(); n != 1 {
		t.Fatalf("a request in the validity interval made a check: %d checks", n)
	}
	// After the interval: one new check.
	clock.add(time.Millisecond)
	r.result(context.Background())
	if n := calls.Load(); n != 2 {
		t.Fatalf("a request after the validity interval: %d checks, want 2", n)
	}
}

// TestReadyResultCopies makes sure that each request gets its own copy of the checks,
// from the check and from a valid result. A change of one copy does not change the
// result of the other requests.
func TestReadyResultCopies(t *testing.T) {
	r := testReadiness(newFakeClock(), time.Second, func(context.Context, func(string)) readyResult { return okResult() })
	for name, res := range map[string]readyResult{
		"the result of the check": r.result(context.Background()),
		"a valid result":          r.result(context.Background()),
	} {
		res.checks[itemDatabase] = "changed"
		if next := r.result(context.Background()); next.checks[itemDatabase] != checkOK {
			t.Fatalf("a change of %s changed the next result: %+v", name, next)
		}
	}
}

// TestReadyStuckCheck makes sure that a check that does not obey its context does not
// hold the requests. At its time limit, the waiting requests get the status 503 with
// the current item unavailable. While the check runs, each request gets that result
// immediately, also after the validity interval. No second check starts. When the
// check ends, a new check can start.
func TestReadyStuckCheck(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	clock := newFakeClock()
	const limit = 50 * time.Millisecond
	r := &readiness{ttl: time.Second, wait: 5 * time.Second, checkTimeout: limit, grace: 10 * time.Millisecond, now: clock.now,
		check: func(_ context.Context, step func(string)) readyResult {
			if calls.Add(1) > 1 {
				return okResult()
			}
			step(itemKeys)
			<-release
			return okResult()
		}}
	timeouts := readyTimeoutCount(t)
	var wg sync.WaitGroup
	var slow atomic.Int32
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			res := r.result(context.Background())
			if time.Since(start) > time.Second {
				slow.Add(1)
			}
			if res.status != http.StatusServiceUnavailable || res.checks[itemKeys] != checkUnavailable ||
				res.checks[itemDatabase] != checkUnknown || res.checks[itemMigrations] != checkUnknown {
				t.Errorf("at the time limit: %+v", res)
			}
		}()
	}
	wg.Wait()
	if n := slow.Load(); n > 0 {
		t.Fatalf("%d requests waited longer than the time limit of the check", n)
	}
	if got := readyTimeoutCount(t) - timeouts; got != 1 {
		t.Fatalf("the metric counts %v checks at the time limit, want 1", got)
	}
	// The check runs: after the validity interval, a request gets the result
	// immediately, and no second check starts.
	clock.add(2 * r.ttl)
	start := time.Now()
	if res := r.result(context.Background()); res.status != http.StatusServiceUnavailable || res.checks[itemKeys] != checkUnavailable {
		t.Fatalf("while the check runs: %+v", res)
	}
	// A request that waits for the check waits for 5 seconds (wait).
	if d := time.Since(start); d > time.Second {
		t.Fatalf("a request waited %v while the check runs", d)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d checks while the first check runs, want 1", n)
	}
	// The check ends: the next request starts a new check.
	close(release)
	deadline := time.Now().Add(10 * time.Second)
	for {
		r.mu.Lock()
		running := r.loading != nil
		r.mu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the check did not end")
		}
		time.Sleep(time.Millisecond)
	}
	if res := r.result(context.Background()); res.status != http.StatusOK || calls.Load() != 2 {
		t.Fatalf("after the end of the check: %+v, %d checks", res, calls.Load())
	}
}

// TestReadyRequestContext makes sure that a request waits only until its context ends.
// The end of the request that started a check does not stop the check. The next
// request gets the result of that check.
func TestReadyRequestContext(t *testing.T) {
	release := make(chan struct{})
	var stopped atomic.Bool
	r := testReadiness(newFakeClock(), time.Minute, func(ctx context.Context, _ func(string)) readyResult {
		select {
		case <-release:
			return okResult()
		case <-ctx.Done():
			stopped.Store(true)
			return newResult()
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if res := r.result(ctx); res.status != http.StatusServiceUnavailable || res.checks[itemDatabase] != checkUnknown {
		t.Fatalf("the first request: %+v, want unknown at the end of its context", res)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the first request waited %v after the end of its context", d)
	}
	close(release)
	if res := r.result(context.Background()); res.status != http.StatusOK || stopped.Load() {
		t.Fatalf("the second request: %+v (the check stopped: %v), want the result of the check", res, stopped.Load())
	}
}

// TestReadyRequestWait makes sure that a request waits for a maximum of the wait, also
// if the check has a longer time limit.
func TestReadyRequestWait(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	r := testReadiness(newFakeClock(), 30*time.Millisecond, func(context.Context, func(string)) readyResult {
		<-release
		return okResult()
	})
	start := time.Now()
	if res := r.result(context.Background()); res.status != http.StatusServiceUnavailable {
		t.Fatalf("result %+v", res)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the request waited %v, want a maximum of the wait", d)
	}
}

// TestReadyPanic makes sure that a panic of the check ends the wait of the requests
// immediately, with the status 503. The next interval makes a new check.
func TestReadyPanic(t *testing.T) {
	var calls atomic.Int32
	clock := newFakeClock()
	r := testReadiness(clock, time.Minute, func(context.Context, func(string)) readyResult {
		calls.Add(1)
		panic("check")
	})
	start := time.Now()
	if res := r.result(context.Background()); res.status != http.StatusServiceUnavailable {
		t.Fatalf("after a panic: %+v", res)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the request waited %v after the panic", d)
	}
	clock.add(r.ttl)
	r.result(context.Background())
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d checks, want 2", n)
	}
}

// TestReadyValidityFromStart makes sure that the validity interval starts at the start
// of the check, not at its end. Thus a result is never older than the interval.
func TestReadyValidityFromStart(t *testing.T) {
	var calls atomic.Int32
	clock := newFakeClock()
	r := testReadiness(clock, time.Minute, func(context.Context, func(string)) readyResult {
		calls.Add(1)
		// The check takes 150 ms of the clock.
		clock.add(150 * time.Millisecond)
		return okResult()
	})
	r.ttl = 200 * time.Millisecond
	start := clock.now()
	r.result(context.Background())
	// 60 ms after the end of the check, and 210 ms after its start.
	clock.add(start.Add(210 * time.Millisecond).Sub(clock.now()))
	r.result(context.Background())
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d checks, want 2: the result of the first check was valid after the interval from its start", n)
	}
}

// TestReadyProductionLimits makes sure of the limits of the process. Two requests
// 100 ms apart make one check. A check is shorter than the wait of a request, and the
// limits are in their ranges.
func TestReadyProductionLimits(t *testing.T) {
	if readyCheckTimeout+readyCheckGrace >= readyWait {
		t.Errorf("a check (%v and %v) is not shorter than the wait of a request (%v)", readyCheckTimeout, readyCheckGrace, readyWait)
	}
	if readyTTL < time.Second || readyTTL > 10*time.Second {
		t.Errorf("the validity interval %v is not from 1 to 10 seconds", readyTTL)
	}
	if readyWait < time.Second || readyWait > 5*time.Second {
		t.Errorf("the wait %v is not from 1 to 5 seconds", readyWait)
	}
	s := storetest.New(t)
	r, err := newReadiness(s, keys.NewManager(s, storetest.MasterKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	if r.ttl != readyTTL || r.wait != readyWait || r.checkTimeout != readyCheckTimeout || r.grace != readyCheckGrace {
		t.Fatalf("the readiness does not use the limits of the process: %v %v %v %v", r.ttl, r.wait, r.checkTimeout, r.grace)
	}
	var calls atomic.Int32
	r.check = func(context.Context, func(string)) readyResult { calls.Add(1); return okResult() }
	r.result(context.Background())
	time.Sleep(100 * time.Millisecond)
	r.result(context.Background())
	if n := calls.Load(); n != 1 {
		t.Fatalf("two requests 100 ms apart made %d checks, want 1", n)
	}
}

// TestReadyCheckTimeLimit makes sure that the check gets a context with its time
// limit. A check that obeys its context ends at the limit with its own result, before
// load stops the wait, and the next check can start.
func TestReadyCheckTimeLimit(t *testing.T) {
	r := &readiness{ttl: time.Second, wait: 5 * time.Second, checkTimeout: 30 * time.Millisecond, grace: time.Second,
		now: newFakeClock().now,
		check: func(ctx context.Context, step func(string)) readyResult {
			step(itemKeys)
			<-ctx.Done()
			res := newResult()
			res.checks[itemDatabase] = checkUnavailable
			return res
		}}
	start := time.Now()
	res := r.result(context.Background())
	if res.checks[itemDatabase] != checkUnavailable || res.checks[itemKeys] != checkUnknown {
		t.Fatalf("result %+v, want the result of the check at its time limit", res)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("the check ended %v after its start, want its time limit", d)
	}
	for {
		r.mu.Lock()
		running := r.loading != nil
		r.mu.Unlock()
		if !running {
			break
		}
		if time.Since(start) > 500*time.Millisecond {
			t.Fatal("the check did not end at its time limit")
		}
		time.Sleep(time.Millisecond)
	}
}
