// Package id makes the opaque IDs and the random secrets of OathID.
package id

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"

	"github.com/oklog/ulid/v2"
)

// The ID prefixes of the API design.
const (
	Tenant      = "ten"
	Client      = "cli"
	Identity    = "idn"
	Credential  = "crd"
	Session     = "ses"
	Flow        = "flw"
	Event       = "evt"
	APIKey      = "key"
	Schema      = "sch"
	Theme       = "thm"
	Webhook     = "whk"
	Audit       = "aud"
	AuthRequest = "arq"
	Refresh     = "rft"
	Outbox      = "obx"
	SigningKey  = "sig"
	Device      = "dvc"
	Connection  = "con"
)

// IdentityImport is the ID prefix of an identity import job.
const IdentityImport = "imp"

// New returns a new ID with the prefix, for example "flw_01JF6R...".
func New(prefix string) string {
	return prefix + "_" + ulid.Make().String()
}

// HasPrefix tells if the ID has the prefix.
func HasPrefix(v, prefix string) bool {
	return strings.HasPrefix(v, prefix+"_") && len(v) > len(prefix)+1
}

// Secret returns a random URL-safe string with n random bytes.
func Secret(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Hash returns the SHA-256 hash of a secret. The store keeps only hashes of secrets.
func Hash(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// Equal compares two strings in constant time.
func Equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// HashString returns the SHA-256 hash of a secret as unpadded Base64url. The store
// keeps client secrets in this form.
func HashString(secret string) string {
	return base64.RawURLEncoding.EncodeToString(Hash(secret))
}
