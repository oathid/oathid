package keys_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/module"
)

// TestRetryAfterEndOfFailedStart makes sure that a failed start is not started again
// for driverRetry after its end. Each start of the test takes 30 seconds.
func TestRetryAfterEndOfFailedStart(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	clock := newTestClock()
	c.fail.Store(true)
	c.clock, c.duration = clock, 30*time.Second
	e.selectDriver(e.tid, ctlDriver)
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	km.SetClock(clock.now)
	if err := km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	starts := func(want int32, what string) {
		t.Helper()
		if n := c.starts.Load(); n != want {
			t.Fatalf("%s: %d starts, want %d", what, n, want)
		}
	}
	for cycle := int32(1); cycle <= 3; cycle++ {
		km.RetryOnce(e.ctx)
		starts(cycle, "a pass at the end of the failed start")
		within(t, "the error of the failed start", func() {
			if _, err := km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{}); !errors.Is(err, keys.ErrDriver) {
				t.Errorf("Sign: %v", err)
			}
		})
		clock.add(keys.DriverRetry - time.Second)
		km.RetryOnce(e.ctx)
		starts(cycle, "a pass before driverRetry after the end of the failed start")
		clock.add(time.Second)
		km.RetryOnce(e.ctx)
		starts(cycle+1, "a pass driverRetry after the end of the failed start")
	}
}

// TestRetryDuringLockedSelection makes sure that a read of the selection that does
// not end in its time limit does not stop the new starts of the failed drivers that
// count. The table tenants has a lock of a different transaction.
func TestRetryDuringLockedSelection(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	e.selectDriver(e.tid, ctlDriver)
	clock := newTestClock()
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	km.SetClock(clock.now)
	km.SetSelectionTimeout(100 * time.Millisecond)
	if err := km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := e.s.Pool().Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(e.ctx, `LOCK TABLE tenants IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	clock.add(keys.SelectionEvery)
	slots := km.DriverSlots()
	within(t, "a pass with a locked selection", func() { km.RetryOnce(e.ctx) })
	if n := c.starts.Load(); n != 2 {
		t.Fatalf("%d starts, want 2: the pass starts the failed driver again", n)
	}
	if err := km.ReadyError(); err == nil || km.DriverSlots() != slots {
		t.Fatalf("after a read that failed: ReadyError %v, %d slots (want %d)", err, km.DriverSlots(), slots)
	}
}

// TestRetryWithCancelledSelection makes sure of a pass whose read of the selection
// fails (a context that ended): ReadyError still reports the failed driver, the
// slots do not change, the pass starts the failed driver again, and the next pass
// reads the selection.
func TestRetryWithCancelledSelection(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	e.selectDriver(e.tid, ctlDriver)
	clock := newTestClock()
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	km.SetClock(clock.now)
	if err := km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	clock.add(keys.SelectionEvery)
	slots := km.DriverSlots()
	ctx, cancel := context.WithCancel(e.ctx)
	cancel()
	km.RetryOnce(ctx)
	if n := c.starts.Load(); n != 2 {
		t.Fatalf("%d starts, want 2", n)
	}
	if err := km.ReadyError(); err == nil || !strings.Contains(err.Error(), ctlDriver) {
		t.Fatalf("ReadyError after a read that failed: %v", err)
	}
	if got := km.DriverSlots(); got != slots {
		t.Fatalf("%d slots after a read that failed, want %d", got, slots)
	}
	// The tenant has a different driver. The next read is earlyReadEvery after the
	// read that gave an error.
	e.selectDriver(e.tid, keys.LocalDriver)
	clock.add(keys.EarlyReadEvery - time.Second)
	km.RetryOnce(e.ctx)
	if err := km.ReadyError(); err == nil {
		t.Fatal("a read before earlyReadEvery after the read that gave an error")
	}
	clock.add(time.Second)
	km.RetryOnce(e.ctx)
	if err := km.ReadyError(); err != nil {
		t.Fatalf("after the next read: %v", err)
	}
}

// TestEarlySelectionRead makes sure that a failed start of a driver that does not
// count allows a read of the selection one minute after the last read, not before.
// Between two reads, a second creation of a tenant with the failed driver does not
// start it again.
func TestEarlySelectionRead(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	clock := newTestClock()
	e.km.SetClock(clock.now)
	if err := e.km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	slots := e.km.DriverSlots()
	for range 2 {
		if _, err := e.newTenant("failing", map[string]string{module.SlotKeyDriver: ctlDriver}); !errors.Is(err, keys.ErrDriver) {
			t.Fatalf("a tenant with a driver that does not start: %v", err)
		}
	}
	if n := c.starts.Load(); n != 1 {
		t.Fatalf("%d starts after two creations, want 1", n)
	}
	clock.add(keys.EarlyReadEvery - time.Second)
	e.km.RetryOnce(e.ctx)
	if got := e.km.DriverSlots(); got != slots+1 {
		t.Fatalf("%d slots before the early read, want %d", got, slots+1)
	}
	clock.add(time.Second)
	e.km.RetryOnce(e.ctx)
	if got := e.km.DriverSlots(); got != slots {
		t.Fatalf("%d slots after the early read, want %d: the read forgets the failed driver", got, slots)
	}
	if n := c.starts.Load(); n != 1 {
		t.Fatalf("%d starts, want 1", n)
	}
}

// TestNewlySelectedDriverFails makes sure that a driver that a tenant selects after
// the start of the process, and that fails in the pass of the read, makes the
// process unavailable. The next pass driverRetry later starts it again.
func TestNewlySelectedDriverFails(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	clock := newTestClock()
	e.km.SetClock(clock.now)
	if err := e.km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.selectDriver(e.tid, ctlDriver)
	clock.add(keys.SelectionEvery)
	e.km.RetryOnce(e.ctx)
	if err := e.km.ReadyError(); err == nil || !strings.Contains(err.Error(), ctlDriver) {
		t.Fatalf("a newly selected driver that failed: %v", err)
	}
	e.km.RetryOnce(e.ctx)
	if n := c.starts.Load(); n != 1 {
		t.Fatalf("%d starts in the pass after the failure, want 1", n)
	}
	clock.add(keys.DriverRetry)
	e.km.RetryOnce(e.ctx)
	if n := c.starts.Load(); n != 2 {
		t.Fatalf("%d starts driverRetry after the failure, want 2", n)
	}
}

// TestRetryPendingStart makes sure that a pass does not make a second goroutine for a
// start while the goroutine of an earlier pass did not end.
func TestRetryPendingStart(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	e.selectDriver(e.tid, ctlDriver)
	clock := newTestClock()
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	km.SetClock(clock.now)
	if err := km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	clock.add(keys.DriverRetry)
	c.hold.Store(true)
	km.RetryOnceNoWait(e.ctx)
	km.RetryOnceNoWait(e.ctx)
	c.waitEntered(t)
	c.hold.Store(false)
	c.releaseAll()
	time.Sleep(200 * time.Millisecond)
	if n := c.starts.Load(); n != 2 {
		t.Fatalf("%d starts, want 2: one goroutine for the start of the two passes", n)
	}
}

// TestRetryProductionLimits pins the limits of the retries of the process.
func TestRetryProductionLimits(t *testing.T) {
	if keys.SelectionEvery != 5*time.Minute || keys.DriverRetry != 10*time.Second || keys.DriverStartLimit != 10*time.Second ||
		keys.EarlyReadEvery != time.Minute || keys.SelectionTimeout != 5*time.Second {
		t.Fatalf("limits %v %v %v %v %v", keys.SelectionEvery, keys.DriverRetry, keys.DriverStartLimit,
			keys.EarlyReadEvery, keys.SelectionTimeout)
	}
}

// TestRetryKeepsBusySlot makes sure that a read of the selection keeps a failed slot
// while a new start of it runs, also if no tenant selects the driver.
func TestRetryKeepsBusySlot(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	e.selectDriver(e.tid, ctlDriver)
	clock := newTestClock()
	km := keys.NewManager(e.s, storetest.MasterKey(t))
	km.SetClock(clock.now)
	if err := km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	clock.add(keys.DriverRetry)
	c.hold.Store(true)
	km.RetryOnceNoWait(e.ctx)
	c.waitEntered(t)
	e.exec(`DELETE FROM tenants WHERE id = $1`, e.tid)
	clock.add(keys.SelectionEvery)
	slots := km.DriverSlots()
	km.RetryOnceNoWait(e.ctx)
	if got := km.DriverSlots(); got != slots {
		t.Fatalf("%d slots after the read, want %d: the slot of the start that runs stays", got, slots)
	}
	c.releaseAll()
}

// TestRetryRightAfterFailedStart makes sure of a start with retry right after a
// failed start of Sign. It does not start the driver again, because the failed start
// ended less than driverRetry before.
func TestRetryRightAfterFailedStart(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	clock := newTestClock()
	e.km.SetClock(clock.now)
	if err := e.km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.selectDriver(e.tid, ctlDriver)
	if _, err := e.km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{}); !errors.Is(err, keys.ErrDriver) {
		t.Fatalf("Sign: %v", err)
	}
	if err := e.km.StartDriverRetry(ctlDriver); !errors.Is(err, keys.ErrDriver) {
		t.Fatalf("a start with retry: %v", err)
	}
	if n := c.starts.Load(); n != 1 {
		t.Fatalf("%d starts, want 1", n)
	}
	clock.add(keys.DriverRetry)
	_ = e.km.StartDriverRetry(ctlDriver)
	if n := c.starts.Load(); n != 2 {
		t.Fatalf("%d starts driverRetry after the failed start, want 2", n)
	}
}

// TestReadKeepsRecentFailedSlot makes sure that a read keeps a failed slot that no
// tenant selects, if its start ended less than driverRetry before. The next creation
// of a tenant with the driver does not start it again. A read after driverRetry
// removes the slot.
func TestReadKeepsRecentFailedSlot(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := newControl(t)
	c.fail.Store(true)
	clock := newTestClock()
	e.km.SetClock(clock.now)
	if err := e.km.StartDrivers(e.ctx); err != nil {
		t.Fatal(err)
	}
	slots := e.km.DriverSlots()
	clock.add(keys.EarlyReadEvery)
	if _, err := e.newTenant("failing", map[string]string{module.SlotKeyDriver: ctlDriver}); !errors.Is(err, keys.ErrDriver) {
		t.Fatalf("a tenant with a driver that does not start: %v", err)
	}
	e.km.RetryOnce(e.ctx)
	if got := e.km.DriverSlots(); got != slots+1 {
		t.Fatalf("%d slots after the read, want %d: the read keeps the recent failed slot", got, slots+1)
	}
	if _, err := e.newTenant("failing", map[string]string{module.SlotKeyDriver: ctlDriver}); !errors.Is(err, keys.ErrDriver) {
		t.Fatalf("a second tenant with the driver: %v", err)
	}
	if n := c.starts.Load(); n != 1 {
		t.Fatalf("%d starts, want 1", n)
	}
	clock.add(keys.EarlyReadEvery)
	e.km.RetryOnce(e.ctx)
	if got := e.km.DriverSlots(); got != slots {
		t.Fatalf("%d slots after the next read, want %d", got, slots)
	}
}

// TestReadKeepsPendingSlot makes sure that a read keeps a failed slot that no tenant
// selects while it has a goroutine for a start (pending).
func TestReadKeepsPendingSlot(t *testing.T) {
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
	slots := e.km.DriverSlots()
	e.km.SetPending(ctlDriver, true)
	clock.add(keys.EarlyReadEvery)
	e.km.RetryOnce(e.ctx)
	if got := e.km.DriverSlots(); got != slots {
		t.Fatalf("%d slots after the read, want %d: the read keeps the pending slot", got, slots)
	}
	e.km.SetPending(ctlDriver, false)
}

// TestEarlyReadOneTime makes sure that an early read sets the flag to false: a pass
// earlyReadEvery after it makes no query.
func TestEarlyReadOneTime(t *testing.T) {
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
	clock.add(keys.EarlyReadEvery)
	pass()
	if n := queries(); n != 1 {
		t.Fatalf("the early read made %d queries, want 1", n)
	}
	clock.add(keys.EarlyReadEvery)
	pass()
	if n := queries(); n != 1 {
		t.Fatalf("a pass earlyReadEvery after the early read made %d more queries, want 0", n-1)
	}
}

// TestDriverBusyPending makes sure that a slot with only the pending flag is busy.
func TestDriverBusyPending(t *testing.T) {
	e := newDriverEnv(t, nil)
	if e.km.DriverBusy(keys.LocalDriver) {
		t.Fatal("the built-in driver is busy")
	}
	e.km.SetPending(keys.LocalDriver, true)
	if !e.km.DriverBusy(keys.LocalDriver) {
		t.Fatal("a slot with the pending flag is not busy")
	}
	e.km.SetPending(keys.LocalDriver, false)
}
