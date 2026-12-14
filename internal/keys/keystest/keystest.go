// Package keystest has a key driver for tests (keys.Driver/v1). The driver keeps the
// private keys in memory, and counts the calls.
package keystest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	extkeys "github.com/oathid/oathid/ext/keys"
	"github.com/oathid/oathid/module"
)

// HandlePrefix is the start of each handle of the driver.
const HandlePrefix = "mem:"

// Driver is a key driver that keeps the private keys in memory.
type Driver struct {
	// Generated is the number of keys that the driver made.
	Generated atomic.Int64
	// Signatures is the number of signatures of the signers of the driver.
	Signatures atomic.Int64

	mu   sync.Mutex
	keys map[string]crypto.Signer
}

// New makes a driver that is not in the registry.
func New() *Driver { return &Driver{keys: map[string]crypto.Signer{}} }

// Register registers a driver with the module ID and returns it. Call it one time
// for each ID in a test binary, for example in a package variable.
func Register(id string) *Driver {
	d := New()
	module.Register(module.KeyDriverV1, module.Info[extkeys.Driver]{
		ID:      id,
		CoreAPI: module.CoreAPIv1_0,
		New:     func(module.Context) (extkeys.Driver, error) { return d, nil },
	})
	return d
}

// Generate makes a key in memory. The handle is not the key.
func (d *Driver) Generate(_ context.Context, k extkeys.Key) (extkeys.Generated, error) {
	var priv crypto.Signer
	var err error
	switch k.Algorithm {
	case extkeys.RS256:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case extkeys.ES256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		err = errors.New("keystest: the algorithm is not supported")
	}
	if err != nil {
		return extkeys.Generated{}, err
	}
	handle := HandlePrefix + k.TenantID + ":" + k.ID
	d.mu.Lock()
	d.keys[handle] = priv
	d.mu.Unlock()
	d.Generated.Add(1)
	return extkeys.Generated{Public: priv.Public(), Handle: []byte(handle)}, nil
}

// Signer returns a signer of a key in memory. The signer is not an RSA or an ECDSA
// private key, as the signer of an HSM.
func (d *Driver) Signer(_ context.Context, _ extkeys.Key, handle []byte) (crypto.Signer, error) {
	d.mu.Lock()
	priv, ok := d.keys[string(handle)]
	d.mu.Unlock()
	if !ok {
		return nil, errors.New("keystest: the driver has no key with this handle")
	}
	return &signer{inner: priv, count: &d.Signatures}, nil
}

// Swap replaces the private key of a handle. Tests use it to make a driver that
// gives a signer of a different key.
func (d *Driver) Swap(handle, from string) {
	d.mu.Lock()
	d.keys[handle] = d.keys[from]
	d.mu.Unlock()
}

type signer struct {
	inner crypto.Signer
	count *atomic.Int64
}

func (s *signer) Public() crypto.PublicKey { return s.inner.Public() }

func (s *signer) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.count.Add(1)
	return s.inner.Sign(r, digest, opts)
}
