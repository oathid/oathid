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
	"time"

	"github.com/go-jose/go-jose/v4"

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
	mods, err := q.GetTenantModules(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return m.driverByID(driverOf(mods))
}

// driverRetry is the time after a failed start of a key driver before the manager
// starts it again. In this time, the manager gives the error again.
const driverRetry = 10 * time.Second

// driverSlot holds the instance of one key driver. Its lock makes sure that only one
// goroutine starts the driver. The start of a different driver does not wait.
type driverSlot struct {
	mu     sync.Mutex
	d      extkeys.Driver
	err    error
	failed time.Time
}

// ErrDriver tells that the key driver of a tenant does not operate: the binary does not have
// it, it did not start, or it gave an error or an incorrect key.
var ErrDriver = errors.New("keys: the key driver failed")

// driverByID returns the instance of the key driver with the module ID. The manager
// makes one instance of each driver, and all tenants use it.
func (m *Manager) driverByID(id string) (extkeys.Driver, error) {
	m.dmu.Lock()
	slot := m.drivers[id]
	if slot == nil {
		slot = &driverSlot{}
		m.drivers[id] = slot
	}
	core := m.core
	m.dmu.Unlock()

	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.d != nil {
		return slot.d, nil
	}
	if slot.err != nil && time.Since(slot.failed) < driverRetry {
		return nil, slot.err
	}
	ctx := context.Background()
	if id == LocalDriver {
		ctx = context.WithValue(ctx, masterKeyKey{}, m.mk)
	}
	d, err := module.New(module.KeyDriverV1, id, module.Context{Context: ctx, Logger: slog.Default(), Core: core})
	if err != nil {
		slot.err, slot.failed = fmt.Errorf("%w: %s: %w", ErrDriver, id, err), time.Now()
		return nil, slot.err
	}
	slot.d, slot.err = d, nil
	return d, nil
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
