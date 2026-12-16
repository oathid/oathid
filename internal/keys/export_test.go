package keys

import (
	"context"
	"maps"
	"slices"
	"time"
)

// SetClock sets the clock of the manager for the test.
func (m *Manager) SetClock(now func() time.Time) { m.now = now }

// SetRetryInterval sets the interval of RetryDrivers for the test.
func (m *Manager) SetRetryInterval(d time.Duration) { m.retryEvery = d }

// SetStartWait sets the time after which StartDrivers returns, for the test.
func (m *Manager) SetStartWait(d time.Duration) { m.startWait = d }

// SetWarnMax sets the maximum number of driver and tenant pairs of the warnings, for
// the test.
func (m *Manager) SetWarnMax(n int) { m.warnMax = n }

// RetryOnce does one pass of RetryDrivers, and returns after the end of its starts.
func (m *Manager) RetryOnce(ctx context.Context) { m.retryDrivers(ctx).Wait() }

// RetryOnceNoWait does one pass of RetryDrivers, and returns before its starts end.
func (m *Manager) RetryOnceNoWait(ctx context.Context) { m.retryDrivers(ctx) }

// StartedDrivers returns the module IDs of the drivers that have an instance, in
// order. A driver whose start runs has no instance.
func (m *Manager) StartedDrivers() []string {
	m.dmu.Lock()
	slots := maps.Clone(m.drivers)
	m.dmu.Unlock()
	var out []string
	for id, slot := range slots {
		if !slot.mu.TryLock() {
			continue
		}
		if slot.d != nil {
			out = append(out, id)
		}
		slot.mu.Unlock()
	}
	slices.Sort(out)
	return out
}

// SetTenantsWithoutKeys sets the list of the tenants for EnsureAll, for the test.
func (m *Manager) SetTenantsWithoutKeys(f func(ctx context.Context) ([]string, error)) {
	m.tenantsWithoutKeys = f
}

// SelectionEvery is selectionEvery for the tests.
const SelectionEvery = selectionEvery

// DriverSlots returns the number of driver slots of the manager.
func (m *Manager) DriverSlots() int {
	m.dmu.Lock()
	defer m.dmu.Unlock()
	return len(m.drivers)
}

// DriverStartLimit is driverStartLimit for the tests.
const DriverStartLimit = driverStartLimit

// SetSelectionTimeout sets the time limit of a read of the selection, for the test.
func (m *Manager) SetSelectionTimeout(d time.Duration) { m.selectionTimeout = d }

// The limits of the retries, for the tests.
const (
	DriverRetry      = driverRetry
	EarlyReadEvery   = earlyReadEvery
	SelectionTimeout = selectionTimeout
)

// StartDriverRetry starts the driver as a pass of RetryDrivers does (retry is true),
// and returns the error.
func (m *Manager) StartDriverRetry(id string) error {
	_, err := m.startDriver(id, m.slot(id, false), true)
	return err
}

// SetPending sets the pending flag of the slot of the driver, for the test.
func (m *Manager) SetPending(id string, v bool) { m.slot(id, false).pending.Store(v) }

// DriverBusy is driverBusy for the tests.
func (m *Manager) DriverBusy(id string) bool { return m.driverBusy(id) }
