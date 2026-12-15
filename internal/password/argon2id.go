package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// The present parameters of a new Argon2id hash. They are the first set of the OWASP
// Password Storage Cheat Sheet: 19 MiB of memory, 2 passes and 1 lane.
const (
	ArgonMemory  uint32 = 19456
	ArgonTime    uint32 = 2
	ArgonThreads uint8  = 1
	ArgonSaltLen        = 16
	ArgonKeyLen         = 32
)

// The limits of the parameters of a hash that the verification accepts. A hash
// outside these limits is not valid. Thus a hash from an import cannot make one
// verification use a very large quantity of memory or time.
const (
	argon2idID      = "argon2id"
	argon2Version   = 19
	maxArgonMemory  = 256 * 1024
	maxArgonTime    = 16
	maxArgonThreads = 64
	minArgonSalt    = 8
	maxArgonSalt    = 64
	minArgonKey     = 16
	maxArgonKey     = 128
)

// b64 is the Base64 encoding of the PHC string format: the standard alphabet
// without padding.
var b64 = base64.RawStdEncoding

// argonParams are the parameters, the salt and the key of an Argon2id hash.
type argonParams struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	key     []byte
}

// current tells if the parameters are the present parameters of a new hash.
func (p argonParams) current() bool {
	return p.memory == ArgonMemory && p.time == ArgonTime && p.threads == ArgonThreads &&
		len(p.salt) == ArgonSaltLen && len(p.key) == ArgonKeyLen
}

// randomBytes returns n random bytes. crypto/rand does not fail on the supported
// systems.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("password: no random bytes: " + err.Error())
	}
	return b
}

// hashArgon2id returns the Argon2id hash of a normalized password with a new salt.
func hashArgon2id(normalized string) string {
	salt := randomBytes(ArgonSaltLen)
	key := argon2.IDKey([]byte(normalized), salt, ArgonTime, ArgonMemory, ArgonThreads, ArgonKeyLen)
	return encodeArgon2id(argonParams{memory: ArgonMemory, time: ArgonTime, threads: ArgonThreads, salt: salt, key: key})
}

// encodeArgon2id returns the PHC string of an Argon2id hash.
func encodeArgon2id(p argonParams) string {
	return fmt.Sprintf("$%s$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2idID, argon2Version, p.memory, p.time, p.threads,
		b64.EncodeToString(p.salt), b64.EncodeToString(p.key))
}

// parseArgon2id reads an Argon2id hash in the PHC string format. It accepts only
// the version 19 and the parameters in the limits.
func parseArgon2id(encoded string) (argonParams, error) {
	var p argonParams
	parts := strings.Split(encoded, "$")
	// "", "argon2id", "v=19", "m=...,t=...,p=...", salt, key
	if len(parts) != 6 || parts[0] != "" || parts[1] != argon2idID || parts[2] != "v="+strconv.Itoa(argon2Version) {
		return p, ErrMalformed
	}
	seen := map[string]bool{}
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || seen[k] {
			return p, ErrMalformed
		}
		seen[k] = true
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return p, ErrMalformed
		}
		switch k {
		case "m":
			p.memory = uint32(n)
		case "t":
			p.time = uint32(n)
		case "p":
			if n > maxArgonThreads {
				return p, ErrMalformed
			}
			p.threads = uint8(n)
		default:
			return p, ErrMalformed
		}
	}
	if len(seen) != 3 || p.threads < 1 || p.time < 1 || p.time > maxArgonTime ||
		p.memory < 8*uint32(p.threads) || p.memory > maxArgonMemory {
		return p, ErrMalformed
	}
	var err error
	if p.salt, err = b64.Strict().DecodeString(parts[4]); err != nil || len(p.salt) < minArgonSalt || len(p.salt) > maxArgonSalt {
		return p, ErrMalformed
	}
	if p.key, err = b64.Strict().DecodeString(parts[5]); err != nil || len(p.key) < minArgonKey || len(p.key) > maxArgonKey {
		return p, ErrMalformed
	}
	return p, nil
}

// checkArgon2id reads an Argon2id hash without a hash calculation.
func checkArgon2id(encoded string) error {
	_, err := parseArgon2id(encoded)
	return err
}

// verifyArgon2id does a check of a password against an Argon2id hash.
func verifyArgon2id(password, encoded string) (bool, error) {
	p, err := parseArgon2id(encoded)
	if err != nil {
		return false, err
	}
	key := argon2.IDKey([]byte(password), p.salt, p.time, p.memory, p.threads, uint32(len(p.key)))
	return subtle.ConstantTimeCompare(key, p.key) == 1, nil
}
