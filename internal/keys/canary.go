package keys

import (
	"context"
	"crypto/rand"
	"errors"

	"github.com/oathid/oathid/internal/store"
)

// canaryAD is the additional data of the canary of the master key. No key of a
// tenant uses it.
const canaryAD = "oathid:master-key-canary"

// ErrMasterKey tells that the master key of the process does not open the canary of
// the database. Thus the master key is not the key that made the database.
var ErrMasterKey = errors.New("keys: the master key does not open the master key canary of the database")

// ErrNoCanary tells that the database has data that a master key protects, but no
// canary of the master key. Thus OathID cannot make sure of the master key.
var ErrNoCanary = errors.New("keys: the database has no master key canary, but it has data that a master key protects")

// CheckMasterKey makes sure that the master key of the process is the master key of
// the database. Call it at the start, before the process gets requests:
//
//  1. It seals 32 random bytes with the master key. It stores them only if the
//     database has no canary and no data that a master key protects (a new
//     database). A canary that the database has stays.
//  2. It reads the canary of the database and opens it with the master key.
//
// It returns ErrNoCanary if the database has data but no canary, and ErrMasterKey
// if the master key does not open the canary. If two processes start on a new
// database at the same time, the canary of the first stays, and the other process
// opens it. The canary is not the key of a tenant, thus the data of a tenant does
// not change the result. The process has one master key: no second key can open the
// canary.
func (m *Manager) CheckMasterKey(ctx context.Context) error {
	q := m.store.Q()
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return err
	}
	if err := q.InsertMasterKeyCanary(ctx, m.mk.Seal(value, canaryAD)); err != nil {
		return err
	}
	sealed, err := q.GetMasterKeyCanary(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNoCanary
	}
	if err != nil {
		return err
	}
	if _, err := m.mk.Open(sealed, canaryAD); err != nil {
		return ErrMasterKey
	}
	return nil
}
