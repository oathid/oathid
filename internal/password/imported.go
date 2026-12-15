package password

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

// The algorithms of imported hashes (issue #42). OathID never makes these hashes. After
// a correct sign-in, NeedsRehash tells the caller to replace each of them with an
// Argon2id hash.
//
// The limits of the parameters keep one verification below approximately the time of
// an Argon2id hash with the maximum parameters of argon2id.go.
const (
	pbkdf2ID = "pbkdf2-sha256"
	scryptID = "scrypt"

	maxPBKDF2Iterations = 5_000_000
	// The scrypt memory is 128 * N * r bytes: a maximum of 256 MiB. The time
	// increases with N * r * p.
	maxScryptLogN   = 20
	maxScryptR      = 32
	maxScryptP      = 16
	maxScryptNR     = 1 << 21
	maxScryptNRP    = 1 << 23
	minBcryptCost   = 4
	maxBcryptCost   = 15
	minImportedSalt = 1
	maxImportedSalt = 1024
	minImportedKey  = 16
	maxImportedKey  = 64
)

// decimal reads a decimal number without a sign and without a leading zero. It
// returns false if the text is not such a number or if the number is larger than
// limit.
func decimal(s string, limit int) (int, bool) {
	if s == "" || len(s) > 10 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n > limit {
		return 0, false
	}
	return n, true
}

// decodeImported decodes the salt or the key of an imported hash: Base64 without
// the "=" characters at the end, with the standard alphabet or the alphabet of
// passlib ("." in place of "+").
func decodeImported(s string, minLen, maxLen int) ([]byte, error) {
	b, err := b64.Strict().DecodeString(strings.ReplaceAll(s, ".", "+"))
	if err != nil || len(b) < minLen || len(b) > maxLen {
		return nil, ErrMalformed
	}
	return b, nil
}

// params reads the parameters "k=v,k=v" of a PHC string. Each value is a number from
// 1 to limit. A key can occur only one time. The keys must be the keys of names: the
// keys of required are necessary, the keys of optional are not.
func params(s string, limit int, required, optional []string) (map[string]int, error) {
	out := map[string]int{}
	for _, kv := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if _, seen := out[k]; !ok || seen || (!slices.Contains(required, k) && !slices.Contains(optional, k)) {
			return nil, ErrMalformed
		}
		n, ok := decimal(v, limit)
		if !ok || n < 1 {
			return nil, ErrMalformed
		}
		out[k] = n
	}
	for _, k := range required {
		if _, ok := out[k]; !ok {
			return nil, ErrMalformed
		}
	}
	return out, nil
}

// ---- PBKDF2-SHA256

// pbkdf2Params are the parameters, the salt and the key of a PBKDF2-SHA256 hash.
type pbkdf2Params struct {
	iterations int
	salt, key  []byte
}

// parsePBKDF2 reads a PBKDF2-SHA256 hash. It accepts two forms:
//
//   - passlib: "$pbkdf2-sha256$<iterations>$<salt>$<key>"
//   - PHC: "$pbkdf2-sha256$i=<iterations>[,l=<key length>]$<salt>$<key>"
func parsePBKDF2(encoded string) (pbkdf2Params, error) {
	var p pbkdf2Params
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "" || parts[1] != pbkdf2ID {
		return p, ErrMalformed
	}
	keyLen := 0
	if n, ok := decimal(parts[2], maxPBKDF2Iterations); ok {
		p.iterations = n
	} else {
		kv, err := params(parts[2], maxPBKDF2Iterations, []string{"i"}, []string{"l"})
		if err != nil {
			return p, err
		}
		p.iterations, keyLen = kv["i"], kv["l"]
	}
	if p.iterations < 1 {
		return p, ErrMalformed
	}
	var err error
	if p.salt, err = decodeImported(parts[3], minImportedSalt, maxImportedSalt); err != nil {
		return p, err
	}
	if p.key, err = decodeImported(parts[4], minImportedKey, maxImportedKey); err != nil {
		return p, err
	}
	if keyLen != 0 && keyLen != len(p.key) {
		return p, ErrMalformed
	}
	return p, nil
}

func checkPBKDF2(encoded string) error {
	_, err := parsePBKDF2(encoded)
	return err
}

func verifyPBKDF2(password, encoded string) (bool, error) {
	p, err := parsePBKDF2(encoded)
	if err != nil {
		return false, err
	}
	key, err := pbkdf2.Key(sha256.New, password, p.salt, p.iterations, len(p.key))
	if err != nil {
		// FIPS 140-only mode refuses a short salt or key.
		return false, ErrMalformed
	}
	return subtle.ConstantTimeCompare(key, p.key) == 1, nil
}

// ---- scrypt

// scryptParams are the parameters, the salt and the key of a scrypt hash.
type scryptParams struct {
	n, r, p   int
	salt, key []byte
}

// parseScrypt reads a scrypt hash in the PHC string format of passlib:
// "$scrypt$ln=<log2 N>,r=<r>,p=<p>$<salt>$<key>".
func parseScrypt(encoded string) (scryptParams, error) {
	var p scryptParams
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "" || parts[1] != scryptID {
		return p, ErrMalformed
	}
	kv, err := params(parts[2], maxScryptP*maxScryptR, []string{"ln", "r", "p"}, nil)
	if err != nil {
		return p, err
	}
	if kv["ln"] > maxScryptLogN || kv["r"] > maxScryptR || kv["p"] > maxScryptP {
		return p, ErrMalformed
	}
	p.n, p.r, p.p = 1<<kv["ln"], kv["r"], kv["p"]
	if p.n*p.r > maxScryptNR || p.n*p.r*p.p > maxScryptNRP {
		return p, ErrMalformed
	}
	if p.salt, err = decodeImported(parts[3], minImportedSalt, maxImportedSalt); err != nil {
		return p, err
	}
	if p.key, err = decodeImported(parts[4], minImportedKey, maxImportedKey); err != nil {
		return p, err
	}
	return p, nil
}

func checkScrypt(encoded string) error {
	_, err := parseScrypt(encoded)
	return err
}

func verifyScrypt(password, encoded string) (bool, error) {
	p, err := parseScrypt(encoded)
	if err != nil {
		return false, err
	}
	key, err := scrypt.Key([]byte(password), p.salt, p.n, p.r, p.p, len(p.key))
	if err != nil {
		return false, ErrMalformed
	}
	return subtle.ConstantTimeCompare(key, p.key) == 1, nil
}

// ---- bcrypt

// bcryptHash is the syntax of a bcrypt hash: the version, the cost with two digits,
// and 53 characters of the bcrypt Base64 alphabet (22 for the salt, 31 for the key).
// For a password of 72 bytes or less, the versions 2a, 2b and 2y calculate the same
// hash. For a longer password, bcrypt uses only the first 72 bytes.
var bcryptHash = regexp.MustCompile(`^\$2[aby]\$([0-9]{2})\$[./A-Za-z0-9]{53}$`)

func checkBcrypt(encoded string) error {
	m := bcryptHash.FindStringSubmatch(encoded)
	if m == nil {
		return ErrMalformed
	}
	if cost, _ := strconv.Atoi(m[1]); cost < minBcryptCost || cost > maxBcryptCost {
		return ErrMalformed
	}
	return nil
}

func verifyBcrypt(password, encoded string) (bool, error) {
	if err := checkBcrypt(encoded); err != nil {
		return false, err
	}
	err := bcrypt.CompareHashAndPassword([]byte(encoded), []byte(password))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, bcrypt.ErrMismatchedHashAndPassword):
		return false, nil
	default:
		return false, ErrMalformed
	}
}
