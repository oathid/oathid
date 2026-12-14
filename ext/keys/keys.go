// Package keys has the interface keys.Driver/v1 of the catalog. A key driver keeps
// the private signing keys of the tenants, for example in an HSM.
//
// The core keeps the public keys, the state of each key and the rotation in
// PostgreSQL. It calls the driver to make a private key and to sign with it. The
// built-in module keys.local encrypts each private key with the master key, and the
// core keeps the encrypted key in PostgreSQL.
//
// The package module registers the modules: module.KeyDriverV1 is this interface.
package keys

import (
	"context"
	"crypto"
)

// Algorithm is a JWS signature algorithm (RFC 7518, section 3.1).
type Algorithm string

// The algorithms of the signing keys.
const (
	// RS256 is RSASSA-PKCS1-v1_5 with SHA-256. The key is an RSA key of 2048 bits
	// or more.
	RS256 Algorithm = "RS256"
	// ES256 is ECDSA with the curve P-256 and SHA-256.
	ES256 Algorithm = "ES256"
)

// Key identifies one signing key of a tenant.
type Key struct {
	// TenantID is the ID of the tenant of the key.
	TenantID string
	// ID is the key ID: the "kid" of the key in the JWKS of the tenant.
	ID string
	// Algorithm is the algorithm of the key.
	Algorithm Algorithm
}

// Generated is a private key that a driver made.
type Generated struct {
	// Public is the public key: *rsa.PublicKey for RS256, *ecdsa.PublicKey with the
	// curve P-256 for ES256.
	Public crypto.PublicKey
	// Handle identifies the private key in the driver. The core keeps the handle in
	// PostgreSQL and gives it to Signer. The handle must not contain the private key
	// without encryption. Its maximum length is 64 KiB.
	Handle []byte
}

// Driver keeps the private signing keys of the tenants. The core calls the methods
// from more than one goroutine at the same time.
type Driver interface {
	// Generate makes a private key for the key k. The core calls it in a database
	// transaction. If the transaction fails, the core does not keep the handle, and
	// the key is not in use.
	Generate(ctx context.Context, k Key) (Generated, error)
	// Signer returns the signer of the private key k. handle is the handle from
	// Generate. The signer makes signatures for the algorithm of the key: PKCS #1
	// v1.5 for RS256, and ECDSA in ASN.1 form, as crypto/ecdsa does, for ES256. The
	// core keeps the signer in memory for a short time.
	Signer(ctx context.Context, k Key, handle []byte) (crypto.Signer, error)
}
