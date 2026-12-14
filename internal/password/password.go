// Package password makes and verifies password hashes. A hash is a string in the PHC
// string format, for example "$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>". Each new
// hash is an Argon2id hash with the present parameters (RFC 9106).
//
// The verification reads the algorithm and the parameters from the hash. Thus a
// hash with earlier parameters stays valid after a change of the parameters, and
// NeedsRehash tells the caller to replace it at the next correct sign-in. Each
// algorithm of the verification is one entry in the table verifiers. Other
// algorithms, for example the hashes of an identity import, add their entries
// there.
//
// The package normalizes each password with Unicode NFKC before the length check, the
// hash and the verification (NIST SP 800-63B-4). It never writes a password to a log
// or to an error.
package password

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"unicode/utf8"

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

// verifier does a check of a normalized password against a hash of one algorithm.
// It returns ErrMalformed if the hash is not valid for the algorithm.
type verifier func(normalized, encoded string) (bool, error)

// verifiers are the algorithms of the verification, by the PHC identifier of the
// algorithm.
var verifiers = map[string]verifier{
	argon2idID: verifyArgon2id,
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
func Verify(ctx context.Context, p, encoded string) (bool, error) {
	var match bool
	var err error
	serr := withSlot(ctx, func() {
		normalized := Normalize(p)
		if v, ok := verifiers[algorithm(encoded)]; ok {
			match, err = v(normalized, encoded)
		} else {
			err = ErrMalformed
		}
		if errors.Is(err, ErrMalformed) {
			_, _ = verifyArgon2id(normalized, Dummy())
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

// BreachedChecker tells if a password is in a list of breached passwords. The
// argument is the normalized password (Normalize). An implementation must operate
// without a connection to the internet, and it must not keep or write the password.
type BreachedChecker interface {
	Breached(ctx context.Context, normalized string) (bool, error)
}

// NoList is the BreachedChecker without a list: it finds no password.
type NoList struct{}

// Breached returns false.
func (NoList) Breached(context.Context, string) (bool, error) { return false, nil }
