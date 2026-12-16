package keys_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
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
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/keys/keystest"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
	"github.com/oathid/oathid/module"
)

// failSigner makes keys, but does not open them. This is the error of a key driver
// for the key of one tenant, for example after an incorrect secret of the tenant.
type failSigner struct{ *keystest.Driver }

func (failSigner) Signer(context.Context, extkeys.Key, []byte) (crypto.Signer, error) {
	return nil, errors.New("the provider refused the request")
}

// otherSigner makes keys, but gives a signer of a different key.
type otherSigner struct{ *keystest.Driver }

func (otherSigner) Signer(context.Context, extkeys.Key, []byte) (crypto.Signer, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// ctlDriver is the module ID of the test driver that a driverControl operates.
const ctlDriver = "keys.test_ctl"

// driverControl sets the start of the driver keys.test_ctl for one test:
//
//   - starts counts the starts.
//   - fail makes the start fail. panics makes the start panic.
//   - hold makes the start end only after release closes. Each such start sends a
//     value on entered.
//   - duration, with clock: each start moves clock by duration. This is a start
//     that takes that time.
type driverControl struct {
	starts       atomic.Int32
	fail, panics atomic.Bool
	hold         atomic.Bool
	clock        *testClock
	duration     time.Duration
	entered      chan struct{}
	release      chan struct{}
	once         sync.Once
}

// control is the driverControl of the test that runs.
var control atomic.Pointer[driverControl]

// newControl sets a new driverControl for the test. At the end of the test, release
// closes.
func newControl(t *testing.T) *driverControl {
	c := &driverControl{entered: make(chan struct{}, 64), release: make(chan struct{})}
	control.Store(c)
	t.Cleanup(c.releaseAll)
	return c
}

// releaseAll closes release.
func (c *driverControl) releaseAll() { c.once.Do(func() { close(c.release) }) }

// waitEntered returns when a start of the driver with hold began.
func (c *driverControl) waitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-c.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no start of the driver began")
	}
}

func init() {
	module.Register(module.KeyDriverV1, module.Info[extkeys.Driver]{ID: "keys.test_failsigner", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (extkeys.Driver, error) { return failSigner{keystest.New()}, nil }})
	module.Register(module.KeyDriverV1, module.Info[extkeys.Driver]{ID: "keys.test_othersigner", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (extkeys.Driver, error) { return otherSigner{keystest.New()}, nil }})
	module.Register(module.KeyDriverV1, module.Info[extkeys.Driver]{ID: ctlDriver, CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (extkeys.Driver, error) {
			c := control.Load()
			c.starts.Add(1)
			if c.panics.Load() {
				panic("the test driver panicked")
			}
			if c.clock != nil {
				c.clock.add(c.duration)
			}
			if c.hold.Load() {
				c.entered <- struct{}{}
				<-c.release
			}
			if c.fail.Load() {
				return nil, errors.New("the provider is not available")
			}
			return keystest.New(), nil
		}})
}

// testClock is a clock that moves only when a test moves it.
type testClock struct{ ns atomic.Int64 }

func newTestClock() *testClock {
	c := &testClock{}
	c.ns.Store(time.Unix(1_000_000, 0).UnixNano())
	return c
}

func (c *testClock) now() time.Time      { return time.Unix(0, c.ns.Load()) }
func (c *testClock) add(d time.Duration) { c.ns.Add(int64(d)) }

// signerErrors returns the value of oathid_key_signer_errors_total for the driver.
func signerErrors(t *testing.T, driver string) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "oathid_key_signer_errors_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "driver" && l.GetValue() == driver {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

// selectDriver gives the tenant the key driver with the module ID in the database.
// The keys of the tenant do not change.
func (e *keyEnv) selectDriver(tenantID, id string) {
	e.t.Helper()
	e.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{modules}', jsonb_build_object('keys.driver', $2::text))
		WHERE id = $1`, tenantID, id)
}

// waitReady waits until ReadyError gives no error.
func waitReady(t *testing.T, km *keys.Manager) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for km.ReadyError() != nil {
		if time.Now().After(deadline) {
			t.Fatalf("ReadyError: %v", km.ReadyError())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// within runs f. If f does not end in 5 seconds, the test stops with an error.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: no result after 5 seconds", what)
	}
}

// TestReadyErrorDriverStart makes sure that the process is unavailable if a key
// driver does not start at the start. The binary does not have its module.
// The failure stays until a new start passes, also after a long time.
func TestReadyErrorDriverStart(t *testing.T) {
	e := newDriverEnv(t, nil)
	clock := newTestClock()
	e.km.SetClock(clock.now)
	if err := e.km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.km.ReadyError(); err != nil {
		t.Fatalf("the built-in driver: %v", err)
	}
	e.selectDriver(e.tid, "keys.nothere")
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	km.SetClock(clock.now)
	if err := km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := km.ReadyError(); err == nil || !strings.Contains(err.Error(), "keys.nothere") {
		t.Fatalf("a driver that the binary does not have: %v", err)
	}
	clock.add(time.Hour)
	km.RetryOnce(e.ctx)
	if err := km.ReadyError(); err == nil {
		t.Fatal("after an hour and a failed start: no error")
	}
}

// TestStartDriversOneQuery makes sure that StartDrivers reads the drivers of all
// tenants with one query, and starts each driver that a tenant selects. The store
// makes a db.query span for each query in a trace: the test counts these spans.
func TestStartDriversOneQuery(t *testing.T) {
	e := newDriverEnv(t, nil)
	for i, id := range []string{"keys.test", "keys.test", "keys.nothere"} {
		other, err := e.newTenant(fmt.Sprintf("other-%d", i), nil)
		if err != nil {
			t.Fatal(err)
		}
		e.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{modules}', jsonb_build_object('keys.driver', $2::text))
			WHERE id = $1`, other, id)
	}
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		_ = tp.Shutdown(context.Background())
	})
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	ctx, span := tp.Tracer("test").Start(e.ctx, "start")
	if err := km.StartDrivers(ctx); err != nil {
		t.Fatal(err)
	}
	span.End()
	queries := 0
	for _, sp := range rec.Ended() {
		if sp.Name() == "db.query" {
			queries++
		}
	}
	if queries != 1 {
		t.Fatalf("StartDrivers made %d queries, want 1", queries)
	}
	if err := km.ReadyError(); err == nil || !strings.Contains(err.Error(), "keys.nothere") {
		t.Fatalf("ReadyError: %v, want the driver keys.nothere", err)
	}
	if got := km.StartedDrivers(); !slices.Equal(got, []string{keys.LocalDriver, "keys.test"}) {
		t.Fatalf("the drivers that started: %v", got)
	}
}

// TestCheckMasterKeyConcurrent makes sure that concurrent starts on a new database
// keep one canary, and that each start opens it.
func TestCheckMasterKeyConcurrent(t *testing.T) {
	s := storetest.New(t)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- keys.NewManager(s, storetest.MasterKey(t)).CheckMasterKey(context.Background())
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("a concurrent start: %v", err)
		}
	}
	var rows int
	if err := s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM master_key_canary`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("the canary: %d rows, %v", rows, err)
	}
}

// TestReadyErrorRecovery makes sure that the process is available again after a new
// start of a failed key driver passes.
func TestReadyErrorRecovery(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	e.selectDriver(e.tid, ctlDriver)
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	clock := newTestClock()
	km.SetClock(clock.now)
	if err := km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := km.ReadyError(); err == nil {
		t.Fatal("a failed start: no error")
	}
	c.fail.Store(false)
	if err := km.ReadyError(); err == nil {
		t.Fatal("the failure stays until a new start passes")
	}
	clock.add(keys.DriverRetry)
	km.RetryOnce(e.ctx)
	if err := km.ReadyError(); err != nil {
		t.Fatalf("after a start that passed: %v", err)
	}
}

// TestRetryDrivers makes sure that RetryDrivers starts a failed key driver again at
// its interval, and that Sign does not start a failed driver again.
func TestRetryDrivers(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	e.selectDriver(e.tid, ctlDriver)
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	clock := newTestClock()
	km.SetClock(clock.now)
	if err := km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	clock.add(time.Hour)
	for range 3 {
		if _, err := km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{}); !errors.Is(err, keys.ErrDriver) {
			t.Fatalf("Sign with a failed driver: %v", err)
		}
	}
	if n := c.starts.Load(); n != 1 {
		t.Fatalf("Sign started the failed driver again: %d starts, want 1", n)
	}
	c.fail.Store(false)
	km.SetRetryInterval(10 * time.Millisecond)
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	go km.RetryDrivers(ctx)
	waitReady(t, km)
}

// TestRetryDriversLongStart makes sure that RetryDrivers does not start a driver
// again while a start of the driver runs. Also, no other start begins after it. The failure
// of the last start stays while the new start runs.
func TestRetryDriversLongStart(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	e.selectDriver(e.tid, ctlDriver)
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	clock := newTestClock()
	km.SetClock(clock.now)
	if err := km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	clock.add(keys.DriverRetry)
	c.fail.Store(false)
	c.hold.Store(true)
	km.SetRetryInterval(2 * time.Millisecond)
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	go km.RetryDrivers(ctx)
	c.waitEntered(t)
	// Many intervals of RetryDrivers.
	time.Sleep(100 * time.Millisecond)
	if n := c.starts.Load(); n != 2 {
		t.Fatalf("%d starts, want 2: the first start and one retry", n)
	}
	if err := km.ReadyError(); err == nil {
		t.Fatal("no error while the retry of a failed driver runs")
	}
	// The retry fails at its end. No other start begins after it.
	cancel()
	time.Sleep(20 * time.Millisecond)
	c.hold.Store(false)
	c.fail.Store(true)
	c.releaseAll()
	time.Sleep(200 * time.Millisecond)
	if n := c.starts.Load(); n != 2 {
		t.Fatalf("%d starts after the end of the retry, want 2", n)
	}
	c.fail.Store(false)
	clock.add(keys.DriverRetry)
	km.RetryOnce(e.ctx)
	waitReady(t, km)
}

// TestReadyErrorLongStart makes sure that a start of a key driver that runs makes the
// process unavailable. Its first start runs:
//
//   - A start that runs when StartDrivers returns counts immediately.
//   - A different start counts after driverStartLimit.
func TestReadyErrorLongStart(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.hold.Store(true)
	e.selectDriver(e.tid, ctlDriver)
	clock := newTestClock()
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	km.SetClock(clock.now)
	km.SetStartWait(50 * time.Millisecond)
	within(t, "StartDrivers", func() {
		if err := km.StartDrivers(e.ctx); err != nil {
			t.Error(err)
		}
	})
	var err error
	within(t, "ReadyError", func() { err = km.ReadyError() })
	if err == nil || !strings.Contains(err.Error(), ctlDriver) {
		t.Fatalf("a start that ran when StartDrivers returned: %v", err)
	}
	within(t, "StartedDrivers", func() {
		if got := km.StartedDrivers(); slices.Contains(got, ctlDriver) {
			t.Errorf("the drivers that started: %v", got)
		}
	})
	c.releaseAll()
	waitReady(t, km)

	// A tenant gets the driver after the start of the process. Sign starts the
	// driver.
	c2 := newControl(t)
	c2.hold.Store(true)
	other, err := e.newTenant("other", nil)
	if err != nil {
		t.Fatal(err)
	}
	km2 := keys.NewManager(e.s, storetest.MasterKey(t))
	km2.SetClock(clock.now)
	e.selectDriver(e.tid, keys.LocalDriver)
	if err := km2.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.selectDriver(other, ctlDriver)
	// The time of the next read of the selection.
	clock.add(keys.SelectionEvery)
	go func() { _, _ = km2.Sign(e.ctx, other, keys.DefaultAlg, "JWT", map[string]any{}) }()
	c2.waitEntered(t)
	within(t, "RetryOnce", func() { km2.RetryOnce(e.ctx) })
	within(t, "ReadyError", func() { err = km2.ReadyError() })
	if err != nil {
		t.Fatalf("a start that runs for less than the limit: %v", err)
	}
	clock.add(keys.DriverStartLimit + time.Second)
	within(t, "ReadyError", func() { err = km2.ReadyError() })
	if err == nil || !strings.Contains(err.Error(), ctlDriver) {
		t.Fatalf("a start that runs for longer than the limit: %v", err)
	}
	if n := c2.starts.Load(); n != 1 {
		t.Fatalf("%d starts, want 1: RetryOnce does not start a driver whose start runs", n)
	}
	c2.releaseAll()
	waitReady(t, km2)
}

// TestRetryDriversSettled makes sure that a retry pass makes no query in the
// interval of the reads of the selection. A driver that counts failed in this test.
// After the interval, a pass makes one query.
func TestRetryDriversSettled(t *testing.T) {
	e := newDriverEnv(t, nil)
	e.selectDriver(e.tid, "keys.nothere")
	clock := newTestClock()
	e.km.SetClock(clock.now)
	if err := e.km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		_ = tp.Shutdown(context.Background())
	})
	queries := func() int {
		n := 0
		for _, sp := range rec.Ended() {
			if sp.Name() == "db.query" {
				n++
			}
		}
		return n
	}
	pass := func() {
		ctx, span := tp.Tracer("test").Start(e.ctx, "retry")
		e.km.RetryOnce(ctx)
		span.End()
	}
	clock.add(keys.SelectionEvery - time.Second)
	pass()
	pass()
	if n := queries(); n != 0 {
		t.Fatalf("two passes in the interval made %d queries, want 0", n)
	}
	if err := e.km.ReadyError(); err == nil {
		t.Fatal("the failed driver that counts: no error")
	}
	clock.add(time.Second)
	pass()
	pass()
	if n := queries(); n != 1 {
		t.Fatalf("two passes after the interval made %d queries, want 1", n)
	}
}

// TestReadyErrorDeletedTenantLongStart makes sure of a start of a driver that
// runs after the delete of its last tenant. After the next read of the selection,
// the start does not count.
func TestReadyErrorDeletedTenantLongStart(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.hold.Store(true)
	e.selectDriver(e.tid, ctlDriver)
	clock := newTestClock()
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	km.SetClock(clock.now)
	km.SetStartWait(20 * time.Millisecond)
	if err := km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := km.ReadyError(); err == nil {
		t.Fatal("a start that ran when StartDrivers returned: no error")
	}
	e.exec(`DELETE FROM tenants WHERE id = $1`, e.tid)
	clock.add(keys.SelectionEvery)
	within(t, "RetryOnce", func() { km.RetryOnce(e.ctx) })
	var err error
	within(t, "ReadyError", func() { err = km.ReadyError() })
	if err != nil {
		t.Fatalf("after the delete of the tenant and a retry pass: %v", err)
	}
	if n := c.starts.Load(); n != 1 {
		t.Fatalf("%d starts, want 1", n)
	}
}

// TestEnsureAllDeletedTenant makes sure that EnsureAll skips a tenant that is
// deleted after the list of the tenants without keys.
func TestEnsureAllDeletedTenant(t *testing.T) {
	e := newDriverEnv(t, nil)
	gone, err := e.newTenant("gone", nil)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`DELETE FROM signing_keys WHERE tenant_id = $1 OR tenant_id = $2`, e.tid, gone)
	e.km.SetTenantsWithoutKeys(func(ctx context.Context) ([]string, error) {
		ids, err := e.s.Q().ListTenantsWithoutKeys(ctx, keys.AlgorithmNames())
		if err == nil {
			_, err = e.s.Pool().Exec(ctx, `DELETE FROM tenants WHERE id = $1`, gone)
		}
		slices.Sort(ids)
		return ids, err
	})
	n, err := e.km.EnsureAll(e.ctx)
	if err != nil || n != 1 {
		t.Fatalf("EnsureAll: %d %v, want 1 tenant", n, err)
	}
}

// TestRetryDriversStartsSelectedDriver makes sure that a retry pass starts a driver
// that a tenant selects and that has no slot. The start of a different driver
// failed, thus the retry pass runs.
func TestRetryDriversStartsSelectedDriver(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	e.selectDriver(e.tid, "keys.nothere")
	clock := newTestClock()
	e.km.SetClock(clock.now)
	if err := e.km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	other, err := e.newTenant("other", nil)
	if err != nil {
		t.Fatal(err)
	}
	e.selectDriver(other, ctlDriver)
	clock.add(keys.SelectionEvery)
	e.km.RetryOnce(e.ctx)
	if n := c.starts.Load(); n != 1 {
		t.Fatalf("%d starts of the driver of the new tenant, want 1", n)
	}
	if got := e.km.StartedDrivers(); !slices.Contains(got, ctlDriver) {
		t.Fatalf("the drivers that started: %v", got)
	}
}

// TestReadyErrorUncommittedTenant makes sure that a driver that no tenant of the
// database selects does not make the process unavailable. An owner makes a tenant
// with a driver that does not start: the transaction does not commit.
func TestReadyErrorUncommittedTenant(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	clock := newTestClock()
	e.km.SetClock(clock.now)
	if err := e.km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.newTenant("failing", map[string]string{module.SlotKeyDriver: ctlDriver}); !errors.Is(err, keys.ErrDriver) {
		t.Fatalf("a tenant with a driver that does not start: %v", err)
	}
	if err := e.km.ReadyError(); err != nil {
		t.Fatalf("after the transaction that did not commit: %v", err)
	}
	slots := e.km.DriverSlots()
	e.km.RetryOnce(e.ctx)
	if n := c.starts.Load(); n != 1 {
		t.Fatalf("%d starts, want 1: the retry does not start a driver that does not count", n)
	}
	clock.add(keys.SelectionEvery)
	e.km.RetryOnce(e.ctx)
	if err := e.km.ReadyError(); err != nil {
		t.Fatalf("after a retry: %v", err)
	}
	if got := e.km.DriverSlots(); got != slots-1 {
		t.Fatalf("%d driver slots after the retry, want %d: the retry forgets the failed driver", got, slots-1)
	}
	if n := c.starts.Load(); n != 1 {
		t.Fatalf("%d starts, want 1: the retry starts no driver that no tenant selects", n)
	}
}

// TestReadyErrorTenantDeleted makes sure that the process is available again after
// the delete of the last tenant of a driver that does not start. Also, a tenant that
// gets a failed driver after the start of the process makes the process unavailable
// after the next retry.
func TestReadyErrorTenantDeleted(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	e.selectDriver(e.tid, ctlDriver)
	clock := newTestClock()
	e.km.SetClock(clock.now)
	if err := e.km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.km.ReadyError(); err == nil {
		t.Fatal("a tenant with a driver that does not start: no error")
	}
	e.exec(`DELETE FROM tenants WHERE id = $1`, e.tid)
	clock.add(keys.SelectionEvery)
	e.km.RetryOnce(e.ctx)
	if err := e.km.ReadyError(); err != nil {
		t.Fatalf("after the delete of the tenant: %v", err)
	}

	other, err := e.newTenant("other", nil)
	if err != nil {
		t.Fatal(err)
	}
	e.selectDriver(other, ctlDriver)
	if _, err := e.km.Sign(e.ctx, other, keys.DefaultAlg, "JWT", map[string]any{}); !errors.Is(err, keys.ErrDriver) {
		t.Fatalf("Sign: %v", err)
	}
	clock.add(keys.SelectionEvery)
	e.km.RetryOnce(e.ctx)
	if err := e.km.ReadyError(); err == nil || !strings.Contains(err.Error(), ctlDriver) {
		t.Fatalf("a tenant of the database selects the failed driver: %v", err)
	}
}

// TestDriverStartPanic makes sure that a panic of the start of a driver is a failed
// start. The test makes this check at the start of the process, in Sign and in
// a retry.
func TestDriverStartPanic(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.panics.Store(true)
	other, err := e.newTenant("other", nil)
	if err != nil {
		t.Fatal(err)
	}
	e.selectDriver(other, ctlDriver)
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	clock := newTestClock()
	km.SetClock(clock.now)
	if err := km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := km.ReadyError(); err == nil || !strings.Contains(err.Error(), ctlDriver) {
		t.Fatalf("a start that panicked: %v", err)
	}
	if _, err := km.Sign(e.ctx, other, keys.DefaultAlg, "JWT", map[string]any{}); !errors.Is(err, keys.ErrDriver) {
		t.Fatalf("Sign after a start that panicked: %v", err)
	}
	clock.add(keys.DriverRetry)
	km.RetryOnce(e.ctx)
	if err := km.ReadyError(); err == nil {
		t.Fatal("a retry that panicked: no error")
	}
	// A request is the first call for the driver.
	km2 := keys.NewManager(e.s, storetest.MasterKey(t))
	if _, err := km2.Sign(e.ctx, other, keys.DefaultAlg, "JWT", map[string]any{}); !errors.Is(err, keys.ErrDriver) ||
		!strings.Contains(err.Error(), "panicked") {
		t.Fatalf("Sign with a start that panics: %v", err)
	}
	c.panics.Store(false)
	clock.add(keys.DriverRetry)
	km.RetryOnce(e.ctx)
	if err := km.ReadyError(); err != nil {
		t.Fatalf("after a start that passed: %v", err)
	}
	if n := c.starts.Load(); n != 4 {
		t.Fatalf("%d starts, want 4", n)
	}
}

// TestEnsureAllSkipsBusyDriver makes sure that EnsureAll skips a tenant whose driver
// start runs, and does not start a failed driver again.
func TestEnsureAllSkipsBusyDriver(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.hold.Store(true)
	other, err := e.newTenant("other", nil)
	if err != nil {
		t.Fatal(err)
	}
	e.selectDriver(other, ctlDriver)
	e.exec(`DELETE FROM signing_keys WHERE tenant_id = $1`, other)
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	km.SetStartWait(20 * time.Millisecond)
	if err := km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	within(t, "EnsureAll", func() {
		if n, err := km.EnsureAll(e.ctx); n != 0 || err != nil {
			t.Errorf("EnsureAll with a start that runs: %d %v", n, err)
		}
	})
	c.releaseAll()
	waitReady(t, km)

	c2 := newControl(t)
	c2.fail.Store(true)
	km2 := keys.NewManager(e.s, storetest.MasterKey(t))
	if err := km2.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := km2.EnsureAll(e.ctx); n != 0 || err != nil {
		t.Fatalf("EnsureAll with a failed driver: %d %v", n, err)
	}
	if n := c2.starts.Load(); n != 1 {
		t.Fatalf("%d starts, want 1: EnsureAll started the failed driver", n)
	}
}

// TestReadyErrorConcurrentFirstUse makes sure that ReadyError and the first call for
// a key driver can run at the same time (go test -race).
func TestReadyErrorConcurrentFirstUse(t *testing.T) {
	e := newDriverEnv(t, map[string]string{module.SlotKeyDriver: "keys.test"})
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var readyErrs atomic.Int32
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if km.ReadyError() != nil {
					readyErrs.Add(1)
				}
			}
		}()
	}
	var signers sync.WaitGroup
	for range 8 {
		signers.Add(1)
		go func() {
			defer signers.Done()
			if _, err := km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{}); err != nil {
				t.Error(err)
			}
		}()
	}
	signers.Wait()
	close(stop)
	wg.Wait()
	if n := readyErrs.Load(); n > 0 {
		t.Fatalf("ReadyError gave %d errors during the first use of a driver", n)
	}
}

// TestReadyErrorKeyOfOneTenant makes sure that a key that a driver does not open for
// one tenant does not make the process unavailable. The test has two cases:
//
//   - An external driver refuses the key.
//   - The built-in driver cannot decrypt the key.
//
// The metric counts each error.
func TestReadyErrorKeyOfOneTenant(t *testing.T) {
	e := newDriverEnv(t, map[string]string{module.SlotKeyDriver: "keys.test_failsigner"})
	before := signerErrors(t, "keys.test_failsigner")
	if _, err := e.km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{}); !errors.Is(err, keys.ErrDriver) {
		t.Fatalf("Sign: %v", err)
	}
	if err := e.km.ReadyError(); err != nil {
		t.Fatalf("an error of an external driver for one tenant: %v", err)
	}
	if got := signerErrors(t, "keys.test_failsigner"); got != before+1 {
		t.Fatalf("the metric of the external driver is %v, want %v", got, before+1)
	}

	broken, err := e.newTenant("broken", nil)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE signing_keys SET private_key_enc = 'not a sealed key' WHERE tenant_id = $1`, broken)
	before = signerErrors(t, keys.LocalDriver)
	if _, err := e.km.Sign(e.ctx, broken, keys.DefaultAlg, "JWT", map[string]any{}); !errors.Is(err, keys.ErrDriver) {
		t.Fatalf("Sign with a key that the driver cannot decrypt: %v", err)
	}
	if err := e.km.ReadyError(); err != nil {
		t.Fatalf("a key of the built-in driver that does not decrypt: %v", err)
	}
	if got := signerErrors(t, keys.LocalDriver); got != before+1 {
		t.Fatalf("the metric of the built-in driver is %v, want %v", got, before+1)
	}
}

// TestSignerWarningInterval makes sure that the log has a maximum of one warning in a
// minute for each driver and tenant. The metric counts each error.
func TestSignerWarningInterval(t *testing.T) {
	e := newDriverEnv(t, map[string]string{module.SlotKeyDriver: "keys.test_failsigner"})
	other, err := e.newTenant("other", map[string]string{module.SlotKeyDriver: "keys.test_failsigner"})
	if err != nil {
		t.Fatal(err)
	}
	clock := newTestClock()
	e.km.SetClock(clock.now)
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	warnings := func() int { return strings.Count(buf.String(), "the key driver did not open a key") }
	sign := func(tid string) { _, _ = e.km.Sign(e.ctx, tid, keys.DefaultAlg, "JWT", map[string]any{}) }
	before := signerErrors(t, "keys.test_failsigner")
	for range 3 {
		sign(e.tid)
	}
	if n := warnings(); n != 1 {
		t.Fatalf("3 errors of one tenant in a minute gave %d warnings, want 1", n)
	}
	sign(other)
	if n := warnings(); n != 2 {
		t.Fatalf("an error of a second tenant: %d warnings, want 2", n)
	}
	clock.add(time.Minute)
	sign(e.tid)
	if n := warnings(); n != 3 {
		t.Fatalf("an error after a minute: %d warnings, want 3", n)
	}
	if got := signerErrors(t, "keys.test_failsigner"); got != before+5 {
		t.Fatalf("the metric is %v, want %v", got, before+5)
	}
}

// TestSignerWarningLimit makes sure that the manager keeps a limited number of
// driver and tenant pairs for the warnings.
func TestSignerWarningLimit(t *testing.T) {
	mods := map[string]string{module.SlotKeyDriver: "keys.test_failsigner"}
	e := newDriverEnv(t, mods)
	var tenants []string
	for i := range 3 {
		tid, err := e.newTenant(fmt.Sprintf("t-%d", i), mods)
		if err != nil {
			t.Fatal(err)
		}
		tenants = append(tenants, tid)
	}
	clock := newTestClock()
	e.km.SetClock(clock.now)
	e.km.SetWarnMax(2)
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	warnings := func() int { return strings.Count(buf.String(), "the key driver did not open a key") }
	for _, tid := range tenants {
		_, _ = e.km.Sign(e.ctx, tid, keys.DefaultAlg, "JWT", map[string]any{})
	}
	if n := warnings(); n != 2 {
		t.Fatalf("3 tenants with a limit of 2: %d warnings, want 2", n)
	}
	clock.add(time.Minute)
	_, _ = e.km.Sign(e.ctx, tenants[2], keys.DefaultAlg, "JWT", map[string]any{})
	if n := warnings(); n != 3 {
		t.Fatalf("after a minute: %d warnings, want 3", n)
	}
}

// TestSignerMismatch makes sure that a signer of a different key counts as an error
// of the driver.
func TestSignerMismatch(t *testing.T) {
	e := newDriverEnv(t, map[string]string{module.SlotKeyDriver: "keys.test_othersigner"})
	before := signerErrors(t, "keys.test_othersigner")
	if _, err := e.km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{}); !errors.Is(err, keys.ErrDriver) {
		t.Fatalf("Sign: %v", err)
	}
	if got := signerErrors(t, "keys.test_othersigner"); got != before+1 {
		t.Fatalf("the metric is %v, want %v", got, before+1)
	}
	if err := e.km.ReadyError(); err != nil {
		t.Fatalf("a signer of a different key for one tenant: %v", err)
	}
}

// TestCheckMasterKey makes sure of the canary of the master key. The first check on
// a new database stores the canary. The same master key opens it. A different
// master key gives ErrMasterKey. The key of a tenant does not change the result.
func TestCheckMasterKey(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	if err := km.CheckMasterKey(ctx); err != nil {
		t.Fatalf("the first check: %v", err)
	}
	canaryRows := func() int {
		t.Helper()
		var rows int
		if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM master_key_canary`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	if n := canaryRows(); n != 1 {
		t.Fatalf("the canary: %d rows", n)
	}
	tn := &store.Tenant{Slug: "acme", Name: "acme", Issuer: "https://acme.example", UIURL: "https://acme.example"}
	if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, tn) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, `UPDATE signing_keys SET private_key_enc = 'not a sealed key' WHERE tenant_id = $1`, tn.ID); err != nil {
		t.Fatal(err)
	}
	if err := keys.NewManager(s, storetest.MasterKey(t)).CheckMasterKey(ctx); err != nil {
		t.Fatalf("the same master key, and a key of a tenant that does not decrypt: %v", err)
	}
	if err := keys.NewManager(s, otherMasterKey(t)).CheckMasterKey(ctx); !errors.Is(err, keys.ErrMasterKey) {
		t.Fatalf("a different master key: %v", err)
	}
	if n := canaryRows(); n != 1 {
		t.Fatalf("the canary after the checks: %d rows", n)
	}
}

// TestCheckMasterKeyNoCanary makes sure that a database with data but without a
// canary gets no canary: the check gives ErrNoCanary. The data is a tenant, or an
// idempotent response.
func TestCheckMasterKeyNoCanary(t *testing.T) {
	ctx := context.Background()
	for name, seed := range map[string]string{
		"a tenant": `INSERT INTO tenants (id, slug, name, issuer, issuer_host, ui_url)
			VALUES ('ten_x', 'x', 'x', 'https://x.example', 'x.example', 'https://x.example')`,
		"an idempotent response": `INSERT INTO idempotency_keys (scope, key, request_hash, status, body)
			VALUES ('install', 'k', '\x00', 201, '\x00')`,
	} {
		t.Run(name, func(t *testing.T) {
			s := storetest.New(t)
			if _, err := s.Pool().Exec(ctx, seed); err != nil {
				t.Fatal(err)
			}
			if err := keys.NewManager(s, otherMasterKey(t)).CheckMasterKey(ctx); !errors.Is(err, keys.ErrNoCanary) {
				t.Fatalf("CheckMasterKey: %v, want ErrNoCanary", err)
			}
			var rows int
			if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM master_key_canary`).Scan(&rows); err != nil || rows != 0 {
				t.Fatalf("the canary: %d rows, %v", rows, err)
			}
		})
	}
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
