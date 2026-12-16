// Package password makes and verifies password hashes. A hash is a string in the PHC
// string format, for example "$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>". Each new
// hash is an Argon2id hash with the present parameters (RFC 9106).
//
// The verification reads the algorithm and the parameters from the hash. Thus a
// hash with earlier parameters stays valid after a change of the parameters, and
// NeedsRehash tells the caller to replace it at the next correct sign-in. Each
// algorithm of the verification is one entry in the table verifiers.
//
// The hashes of an identity import (issue #42) can also be PBKDF2-SHA256, scrypt or
// bcrypt hashes. Each algorithm has limits for its parameters. Thus a hash from an
// import cannot make one verification use a very large quantity of memory or time.
//
// The package normalizes each password with Unicode NFKC before the length check, the
// hash and the verification (NIST SP 800-63B-4). An imported hash can be the hash of
// the password as the person typed it, because the earlier system did not normalize
// it. Thus the verification also tries the typed form if the NFKC form does not
// agree. The package never writes a password to a log or to an error.
package password

import (
	"context"
	"crypto/pbkdf2"
	"errors"
	"hash"
	"runtime"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/text/unicode/norm"
)

// MaxLength is the maximum length of a new password, in Unicode code points after
// the normalization.
const MaxLength = 128

// ErrMalformed tells that a hash does not have the syntax or the parameters of a
// known algorithm. The error does not contain the hash.
var ErrMalformed = errors.New("password: the hash is not valid")

// Normalize returns the NFKC form of the password.
func Normalize(p string) string { return norm.NFKC.String(p) }

// Length returns the length of the password in Unicode code points after the
// normalization.
func Length(p string) int { return utf8.RuneCountInString(Normalize(p)) }

// verifier is the check and the verification of the hashes of one algorithm.
type verifier struct {
	// check reads a hash without a hash calculation. It returns ErrMalformed if the
	// hash does not have the syntax of the algorithm, or if a parameter is outside
	// the limits.
	check func(encoded string) error
	// verify does a check of a password against a hash. It returns ErrMalformed as
	// check does.
	verify func(password, encoded string) (bool, error)
}

// verifiers are the algorithms of the verification, by the PHC identifier of the
// algorithm. The identifier of a bcrypt hash is its version: 2a, 2b or 2y.
var verifiers = map[string]verifier{
	argon2idID: {check: checkArgon2id, verify: verifyArgon2id},
	pbkdf2ID:   {check: checkPBKDF2, verify: verifyPBKDF2},
	scryptID:   {check: checkScrypt, verify: verifyScrypt},
	"2a":       {check: checkBcrypt, verify: verifyBcrypt},
	"2b":       {check: checkBcrypt, verify: verifyBcrypt},
	"2y":       {check: checkBcrypt, verify: verifyBcrypt},
}

// The hash calculations of the verification. Each verifier calls its hash function
// through one of these variables. Only a test replaces them, to record each
// calculation and its parameters.
var (
	argon2Key     = argon2.IDKey
	pbkdf2Key     = pbkdf2.Key[hash.Hash]
	scryptKey     = scrypt.Key
	bcryptCompare = bcrypt.CompareHashAndPassword
)

// CheckHash tells if OathID can do a check of a password against the hash. The hash
// must have a known algorithm, the syntax of that algorithm and parameters in the
// limits. CheckHash does no hash calculation. It returns ErrMalformed if the hash is
// not valid. The error does not contain the hash.
func CheckHash(encoded string) error {
	v, ok := verifiers[algorithm(encoded)]
	if !ok {
		return ErrMalformed
	}
	return v.check(encoded)
}

// algorithm returns the PHC identifier of a hash: the text between the first two "$"
// characters.
func algorithm(encoded string) string {
	if !strings.HasPrefix(encoded, "$") {
		return ""
	}
	rest := encoded[1:]
	end := strings.IndexByte(rest, '$')
	if end <= 0 {
		return ""
	}
	return rest[:end]
}

// slots limits the number of hash calculations at the same time. Each Argon2id
// calculation uses ArgonMemory KiB of memory. Thus many password submits at the same
// time make the requests wait, but they do not use all the memory of the process.
var slots = make(chan struct{}, max(2, runtime.GOMAXPROCS(0)))

// withSlot runs fn when a slot is free. It returns the error of the context if the
// context ends first.
func withSlot(ctx context.Context, fn func()) error {
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-slots }()
	fn()
	return nil
}

// Hash returns a new Argon2id hash of the normalized password, with a new random salt
// and the present parameters.
func Hash(ctx context.Context, p string) (string, error) {
	var out string
	if err := withSlot(ctx, func() { out = hashArgon2id(Normalize(p)) }); err != nil {
		return "", err
	}
	return out, nil
}

// Verify tells if the password agrees with the hash. It returns ErrMalformed if the
// hash does not have the syntax of a known algorithm. Then it does a check against the
// dummy hash, thus a hash that is not valid takes the same time as a valid hash. The
// time of the check does not depend on the position of the first byte that is
// different.
//
// Verify does a check of the NFKC form of the password first. If that form does not
// agree, and the typed form is different, it does a check of the typed form. Cause:
// an imported hash can be the hash of the typed form. The second check cannot agree
// with a hash that OathID made. That hash is the hash of an NFKC form, and the NFKC
// form of an NFKC form is the same text. The second check occurs for each algorithm
// and for the dummy hash. Thus the number of checks does not tell if an account
// exists.
func Verify(ctx context.Context, p, encoded string) (bool, error) {
	var match bool
	var err error
	serr := withSlot(ctx, func() {
		normalized := Normalize(p)
		if v, ok := verifiers[algorithm(encoded)]; ok {
			match, err = v.verify(normalized, encoded)
			if err == nil && !match && p != normalized {
				match, err = v.verify(p, encoded)
			}
		} else {
			err = ErrMalformed
		}
		if errors.Is(err, ErrMalformed) {
			_, _ = verifyArgon2id(normalized, Dummy())
			if p != normalized {
				_, _ = verifyArgon2id(p, Dummy())
			}
			match = false
		}
	})
	if serr != nil {
		return false, serr
	}
	return match, err
}

// NeedsRehash tells if a hash must be replaced with a new hash: a hash of a
// different algorithm, or an Argon2id hash with parameters that are not the present
// parameters. The caller makes the new hash after a correct verification, because
// only then does it have the password.
func NeedsRehash(encoded string) bool {
	if algorithm(encoded) != argon2idID {
		return true
	}
	p, err := parseArgon2id(encoded)
	return err != nil || !p.current()
}

var (
	dummyOnce sync.Once
	dummyHash string
)

// Dummy returns a fixed Argon2id hash with the present parameters, of a random
// password that nobody knows. A sign-in without a password hash, for example for an
// unknown identifier, verifies against it. Thus that sign-in takes the same time as a
// sign-in with a hash, and the response time does not tell if the account exists.
func Dummy() string {
	dummyOnce.Do(func() { dummyHash = hashArgon2id(b64.EncodeToString(randomBytes(32))) })
	return dummyHash
}

// BreachedChecker tells if a password is in a list of breached passwords. typed is
// the password as the person typed it. normalized is its NFKC form (Normalize). The
// two are equal for most passwords. A list of breached passwords
// contains the passwords as people typed them, thus an implementation looks for
// the two forms. An implementation must operate without a connection to the
// internet, and it must not keep or write the password.
type BreachedChecker interface {
	Breached(ctx context.Context, typed, normalized string) (bool, error)
}

// NoList is the BreachedChecker without a list: it finds no password.
type NoList struct{}

// Breached returns false.
func (NoList) Breached(context.Context, string, string) (bool, error) { return false, nil }
