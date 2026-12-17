package keys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	extkeys "github.com/oathid/oathid/ext/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/module"
)

// LocalDriver is the module ID of the built-in key driver. It encrypts each private
// key with the master key, and the core keeps the encrypted key in PostgreSQL.
const LocalDriver = "keys.local"

// maxHandle is the maximum length of the handle of a key from a driver.
const maxHandle = 64 << 10

// masterKeyKey is the context key of the master key. Only the context of the
// built-in driver has the master key.
type masterKeyKey struct{}

func init() {
	module.Register(module.KeyDriverV1, module.Info[extkeys.Driver]{
		ID:      LocalDriver,
		CoreAPI: module.CoreAPIv1_2,
		New:     newLocalDriver,
		Name:    "Local (master key)",
	})
}

func newLocalDriver(c module.Context) (extkeys.Driver, error) {
	mk, _ := c.Value(masterKeyKey{}).(*MasterKey)
	if mk == nil {
		return nil, errors.New("the core gave no master key")
	}
	return &localDriver{mk: mk}, nil
}

// localDriver is the built-in key driver. The handle of a key is its private key
// (PKCS #8), encrypted with the master key. The additional data of the encryption
// is the tenant ID and the key ID.
type localDriver struct {
	mk *MasterKey
}

func (d *localDriver) Generate(_ context.Context, k extkeys.Key) (extkeys.Generated, error) {
	priv, err := generate(jose.SignatureAlgorithm(k.Algorithm))
	if err != nil {
		return extkeys.Generated{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return extkeys.Generated{}, err
	}
	return extkeys.Generated{Public: priv.Public(), Handle: d.mk.Seal(der, k.TenantID+":"+k.ID)}, nil
}

func (d *localDriver) Signer(_ context.Context, k extkeys.Key, handle []byte) (crypto.Signer, error) {
	der, err := d.mk.Open(handle, k.TenantID+":"+k.ID)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	pk, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	signer, ok := pk.(crypto.Signer)
	if !ok {
		return nil, errors.New("the private key is not a signer")
	}
	return signer, nil
}

// driverOf returns the ID of the key driver that the tenant selects.
func driverOf(modules map[string]string) string {
	return module.Selected(modules, module.SlotKeyDriver)
}

// driver returns the key driver of the tenant. q is the transaction of the caller,
// or a query outside a transaction.
func (m *Manager) driver(ctx context.Context, q *store.Q, tenantID string) (extkeys.Driver, error) {
	_, d, err := m.tenantDriver(ctx, q, tenantID)
	return d, err
}

// tenantDriver returns the module ID and the instance of the key driver of the
// tenant.
func (m *Manager) tenantDriver(ctx context.Context, q *store.Q, tenantID string) (string, extkeys.Driver, error) {
	mods, err := q.GetTenantModules(ctx, tenantID)
	if err != nil {
		return "", nil, err
	}
	id := driverOf(mods)
	d, err := m.driverByID(id)
	return id, d, err
}

// driverRetry is the interval of RetryDrivers, and the minimum time between the end
// of a failed start of a driver and its next start (retryDrivers).
const driverRetry = 10 * time.Second

// driverStartLimit is the time after which a start of a key driver that did not end
// makes the process unavailable (ReadyError).
const driverStartLimit = 10 * time.Second

// driverSlot holds the instance of one key driver. Its lock makes sure that only one
// goroutine starts the driver. The start of a different driver is independent.
//
// ReadyError reads failure, starting and counted:
//
//   - failure: the last failed start, until a new start passes.
//   - starting: the start that runs, or nil.
//   - counted: a tenant selects the driver, from the last read of the tenants
//     (StartDrivers or RetryDrivers). ReadyError counts only these drivers. Thus a
//     driver of a tenant that the database does not have (for example, of a
//     transaction that did not commit) does not make the process unavailable.
//
// pending tells that retryDrivers made a goroutine for a start of the driver, and
// that this goroutine did not end.
type driverSlot struct {
	mu       sync.Mutex
	d        extkeys.Driver
	err      error
	failure  atomic.Pointer[driverFailure]
	starting atomic.Pointer[driverStart]
	counted  atomic.Bool
	pending  atomic.Bool
}

// busy tells if a start of the driver runs, or if a goroutine for a start exists.
func (slot *driverSlot) busy() bool {
	return slot.starting.Load() != nil || slot.pending.Load()
}

// driverFailure is a failed start of a key driver: its error, and the time of the
// end of the start.
type driverFailure struct {
	err error
	at  time.Time
}

// driverStart is one start of a key driver:
//
//   - at: the time of the start, with the monotonic clock reading of time.Now.
//   - overdue: the start ran when StartDrivers returned.
type driverStart struct {
	at      time.Time
	overdue atomic.Bool
}

// ErrDriver tells that the key driver of a tenant does not operate: the binary does not have
// it, it did not start, or it gave an error or an incorrect key.
var ErrDriver = errors.New("keys: the key driver failed")

// slot returns the slot of the driver with the module ID. It makes the slot if the
// manager has no slot for the driver.
func (m *Manager) slot(id string, counted bool) *driverSlot {
	m.dmu.Lock()
	defer m.dmu.Unlock()
	slot := m.drivers[id]
	if slot == nil {
		slot = &driverSlot{}
		m.drivers[id] = slot
	}
	if counted {
		slot.counted.Store(true)
	}
	return slot
}

// driverByID returns the instance of the key driver with the module ID. The manager
// makes one instance of each driver, and all tenants use it. The first call for a
// driver starts it. After a failed start, driverByID returns the error of that
// start. RetryDrivers starts the driver again.
func (m *Manager) driverByID(id string) (extkeys.Driver, error) {
	return m.startDriver(id, m.slot(id, false), false)
}

// startDriver returns the instance of the key driver in the slot, and starts the
// driver if it has no instance. After a failed start, it starts the driver again
// only if retry is true, and only driverRetry or more after the end of the failed
// start. A failed start of a driver that does not count makes the next pass of
// RetryDrivers read the selection early (earlyRead).
func (m *Manager) startDriver(id string, slot *driverSlot, retry bool) (extkeys.Driver, error) {
	m.dmu.Lock()
	core := m.core
	m.dmu.Unlock()

	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.d != nil {
		return slot.d, nil
	}
	if slot.err != nil && !retry {
		return nil, slot.err
	}
	if f := slot.failure.Load(); f != nil && m.now().Sub(f.at) < driverRetry {
		return nil, slot.err
	}
	slot.starting.Store(&driverStart{at: m.now()})
	defer slot.starting.Store(nil)
	d, err := m.newDriver(id, core)
	if err != nil {
		slot.err = fmt.Errorf("%w: %s: %w", ErrDriver, id, err)
		slot.failure.Store(&driverFailure{err: slot.err, at: m.now()})
		if !slot.counted.Load() {
			m.earlyRead.Store(true)
		}
		return nil, slot.err
	}
	slot.d, slot.err = d, nil
	slot.failure.Store(nil)
	return d, nil
}

// newDriver makes an instance of the key driver. A panic of the module becomes an
// error: a failed start.
func (m *Manager) newDriver(id string, core module.Core) (d extkeys.Driver, err error) {
	defer func() {
		if r := recover(); r != nil {
			d, err = nil, fmt.Errorf("the start of the module panicked: %v", r)
		}
	}()
	ctx := context.Background()
	if id == LocalDriver {
		ctx = context.WithValue(ctx, masterKeyKey{}, m.mk)
	}
	return module.New(module.KeyDriverV1, id, module.Context{Context: ctx, Logger: slog.Default(), Core: core})
}

// selectedDrivers returns the module IDs of the key drivers that the tenants select.
// It makes one query.
func (m *Manager) selectedDrivers(ctx context.Context) (map[string]bool, error) {
	raw, err := m.store.Q().ListSelectedModules(ctx, module.SlotKeyDriver)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(raw))
	for _, r := range raw {
		out[driverOf(map[string]string{module.SlotKeyDriver: r})] = true
	}
	return out, nil
}

// StartDrivers starts each key driver that a tenant selects, before the process gets
// requests. It reads the tenants with one query. Each driver starts in its own
// goroutine. StartDrivers returns when the starts end, or after the start limit
// (startWait). A start that runs at that time makes the process unavailable until
// it ends. If a driver does not start, the process is unavailable until a new start
// passes (RetryDrivers).
func (m *Manager) StartDrivers(ctx context.Context) error {
	ids, err := m.selectedDrivers(ctx)
	if err != nil {
		return err
	}
	m.dmu.Lock()
	m.selectionRead = m.now()
	m.dmu.Unlock()
	var wg sync.WaitGroup
	slots := map[string]*driverSlot{}
	for id := range ids {
		slot := m.slot(id, true)
		slots[id] = slot
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.startDriver(id, slot, false); err != nil {
				slog.ErrorContext(ctx, "keys: a key driver did not start", "driver", id, "err", err)
			}
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	t := time.NewTimer(m.startWait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		for id, slot := range slots {
			if st := slot.starting.Load(); st != nil {
				// The start ran when StartDrivers returned.
				st.overdue.Store(true)
				slog.ErrorContext(ctx, "keys: the start of a key driver did not end", "driver", id, "limit", m.startWait)
			}
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

// RetryDrivers runs retryDrivers at the interval driverRetry, until ctx ends.
func (m *Manager) RetryDrivers(ctx context.Context) {
	t := time.NewTicker(m.retryEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.retryDrivers(ctx)
	}
}

// The limits of the reads of the selection (retryDrivers):
//
//   - selectionEvery: the minimum time between two reads.
//   - earlyReadEvery: after a failed start of a driver that does not count, the
//     minimum time between two reads.
//   - selectionTimeout: the time limit of one read. The read is one query on all
//     tenants.
const (
	selectionEvery   = 5 * time.Minute
	earlyReadEvery   = time.Minute
	selectionTimeout = 5 * time.Second
)

// retryDrivers is one pass of RetryDrivers. It has two steps:
//
//  1. It starts again each failed driver that counts, if its last start ended
//     driverRetry or more before. This step makes no query.
//  2. It reads the drivers that the tenants select (one query, with the time limit
//     selectionTimeout). It reads them at most one time in selectionEvery. In these
//     cases, it reads them at most one time in earlyReadEvery:
//     - after a failed start of a driver that does not count
//     - after a read that gave an error
//     After the read, each driver counts only if a tenant selects it. The pass forgets each failed
//     driver that no tenant selects, if no start of it runs and its last start
//     ended driverRetry or more before. It starts each selected driver that has no
//     slot. A start that runs for a driver that no tenant selects does not count.
//
// Each start has its own goroutine. A driver whose start runs, or that has a
// goroutine for a start (pending), does not start again. The returned group ends
// when these starts end.
func (m *Manager) retryDrivers(ctx context.Context) *sync.WaitGroup {
	var wg sync.WaitGroup
	// start makes the goroutine of a start. Call it with dmu held.
	start := func(id string, slot *driverSlot) {
		slot.pending.Store(true)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer slot.pending.Store(false)
			if _, err := m.startDriver(id, slot, true); err == nil {
				slog.InfoContext(ctx, "keys: a key driver started", "driver", id)
			}
		}()
	}
	now := m.now()
	m.dmu.Lock()
	for id, slot := range m.drivers {
		if f := slot.failure.Load(); f != nil && slot.counted.Load() && !slot.busy() && now.Sub(f.at) >= driverRetry {
			start(id, slot)
		}
	}
	since := now.Sub(m.selectionRead)
	reread := since >= selectionEvery || (m.earlyRead.Load() && since >= earlyReadEvery)
	if reread {
		// A failed start that occurs during the read sets the flag again.
		m.earlyRead.Swap(false)
	}
	m.dmu.Unlock()
	if !reread {
		return &wg
	}
	rctx, cancel := context.WithTimeout(ctx, m.selectionTimeout)
	selected, err := m.selectedDrivers(rctx)
	cancel()
	m.dmu.Lock()
	defer m.dmu.Unlock()
	// The next read is selectionEvery after this one, or earlyReadEvery after it if
	// the flag is set.
	m.selectionRead = now
	if err != nil {
		m.earlyRead.Store(true)
		slog.WarnContext(ctx, "keys: read the key drivers of the tenants: the manager reads them again after earlyReadEvery", "err", err)
		return &wg
	}
	for id, slot := range m.drivers {
		slot.counted.Store(selected[id])
		f := slot.failure.Load()
		if f == nil || selected[id] {
			continue
		}
		// The manager keeps a failed slot that no tenant selects while a start of it
		// runs. It also keeps it for driverRetry after the end of its last start.
		// Then the next read examines it again.
		if slot.busy() || now.Sub(f.at) < driverRetry {
			m.earlyRead.Store(true)
			continue
		}
		delete(m.drivers, id)
	}
	for id := range selected {
		if m.drivers[id] == nil {
			slot := &driverSlot{}
			slot.counted.Store(true)
			m.drivers[id] = slot
			start(id, slot)
		}
	}
	return &wg
}

// driverBusy tells if the start of the driver with the module ID failed, or if a
// start runs.
func (m *Manager) driverBusy(id string) bool {
	m.dmu.Lock()
	slot := m.drivers[id]
	m.dmu.Unlock()
	return slot != nil && (slot.failure.Load() != nil || slot.busy())
}

// signerErrors counts the errors of a key driver with the key of a tenant. Such an
// error belongs to the tenant, not to the process.
var signerErrors = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "oathid_key_signer_errors_total",
	Help: "The number of errors of a key driver with the signing key of a tenant, by driver.",
}, []string{"driver"})

// signerWarnInterval is the minimum time between two warnings of the log for one key
// driver and one tenant. The metric counts each error.
const signerWarnInterval = time.Minute

// signerWarnMax is the maximum number of driver and tenant pairs that the manager
// keeps for the warnings. If the manager keeps this number of pairs in
// signerWarnInterval, a new pair gets no warning.
const signerWarnMax = 1024

// signerFailed counts an error of the driver with the key of a tenant. For each
// driver and tenant, it writes a maximum of one warning in signerWarnInterval.
func (m *Manager) signerFailed(ctx context.Context, driverID, tenantID string, err error) {
	signerErrors.WithLabelValues(driverID).Inc()
	now := m.now()
	key := driverID + "\x00" + tenantID
	m.wmu.Lock()
	if last, ok := m.warned[key]; ok && now.Sub(last) < signerWarnInterval {
		m.wmu.Unlock()
		return
	}
	if len(m.warned) >= m.warnMax {
		for k, last := range m.warned {
			if now.Sub(last) >= signerWarnInterval {
				delete(m.warned, k)
			}
		}
		if len(m.warned) >= m.warnMax {
			m.wmu.Unlock()
			return
		}
	}
	m.warned[key] = now
	m.wmu.Unlock()
	slog.WarnContext(ctx, "keys: the key driver did not open a key", "driver", driverID, "tenant", tenantID, "err", err)
}

// ReadyError returns an error if the key drivers of the process do not operate. It
// examines only the state of the process: it makes no database query and calls no
// driver. Thus its cost does not depend on the data, and the data of one tenant
// does not change its result. For each driver that a tenant selects (counted), it
// returns an error in these cases:
//
//   - The last start failed, and no new start passed.
//   - A start runs for longer than driverStartLimit, or it ran when StartDrivers
//     returned.
//
// An error of a driver with the key of one tenant does not count. At the start of
// the process, CheckMasterKey makes sure of the master key.
func (m *Manager) ReadyError() error {
	m.dmu.Lock()
	defer m.dmu.Unlock()
	for id, slot := range m.drivers {
		if !slot.counted.Load() {
			continue
		}
		if slot.failure.Load() != nil {
			return fmt.Errorf("the key driver %s did not start", id)
		}
		if st := slot.starting.Load(); st != nil && (st.overdue.Load() || m.now().Sub(st.at) > driverStartLimit) {
			return fmt.Errorf("the start of the key driver %s runs for longer than %v", id, driverStartLimit)
		}
	}
	return nil
}

// checkGenerated does a check of a key from a driver.
func checkGenerated(alg jose.SignatureAlgorithm, g extkeys.Generated) error {
	if len(g.Handle) == 0 || len(g.Handle) > maxHandle {
		return fmt.Errorf("%w: the driver gave a handle of %d bytes", ErrDriver, len(g.Handle))
	}
	ok := false
	switch pub := g.Public.(type) {
	case *rsa.PublicKey:
		ok = alg == jose.RS256 && pub != nil && pub.N != nil && pub.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		ok = alg == jose.ES256 && pub != nil && pub.Curve == elliptic.P256()
	}
	if !ok {
		return fmt.Errorf("%w: the driver gave a public key of type %T for %s", ErrDriver, g.Public, alg)
	}
	return nil
}

// isNil tells if the signer is nil, also a nil pointer in the interface.
func isNil(s crypto.Signer) bool {
	if s == nil {
		return true
	}
	v := reflect.ValueOf(s)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// samePublic tells if the signer has the public key of the JWK.
func samePublic(signer crypto.Signer, pub any) bool {
	p, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && p.Equal(pub)
}
