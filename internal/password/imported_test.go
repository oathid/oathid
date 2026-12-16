package password

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

// importedVectors are hashes from other systems. No test makes them with this
// package:
//   - pbkdf2-sha256 (passlib form): Python hashlib.pbkdf2_hmac, with the passlib
//     Base64 alphabet ("." in place of "+").
//   - pbkdf2-sha256 (PHC form): Python hashlib.pbkdf2_hmac of a password with a
//     ligature, without a normalization.
//   - scrypt: the example of the passlib documentation.
//   - bcrypt: the test vectors of crypt_blowfish (Openwall), with each version.
var importedVectors = []struct {
	name, hash, password string
}{
	{"pbkdf2 passlib", "$pbkdf2-sha256$29000$yMnKy8zNzs/Q0dLT1NXW1w$1kf1.rP9sfYfliow8zgxZBy2wsHeeXN8NQfNwE44Y/k", "correct horse battery staple"},
	{"pbkdf2 phc typed", "$pbkdf2-sha256$i=1000,l=32$MDEyMzQ1Njc4OWFiY2RlZg$IliVIOErRF3Uhrdiqk4uDO3CsfrzBuODYFLH4C6Oopk", "ﬁne-password-ﬁ"},
	{"scrypt passlib", "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CbdRSCdEBsjjJxD+iCs5E", "password"},
	{"bcrypt 2a", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", "U*U"},
	{"bcrypt 2b", "$2b$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", "U*U"},
	{"bcrypt 2y", "$2y$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK", "U*U*"},
}

// TestImportedHashes does a check of a password against a hash of each imported
// algorithm. NeedsRehash is true for each hash.
func TestImportedHashes(t *testing.T) {
	ctx := context.Background()
	for _, v := range importedVectors {
		t.Run(v.name, func(t *testing.T) {
			if err := CheckHash(v.hash); err != nil {
				t.Fatalf("CheckHash: %v", err)
			}
			if ok, err := Verify(ctx, v.password, v.hash); err != nil || !ok {
				t.Fatalf("Verify(correct) = %v %v", ok, err)
			}
			if ok, err := Verify(ctx, v.password+"x", v.hash); err != nil || ok {
				t.Fatalf("Verify(incorrect) = %v %v", ok, err)
			}
			if !NeedsRehash(v.hash) {
				t.Fatal("an imported hash needs no rehash")
			}
		})
	}
}

// TestTypedForm makes sure that the verification also tries the typed form of the
// password. The earlier system hashed the typed form, which has the ligature "ﬁ"
// (U+FB01). Its NFKC form has "fi".
func TestTypedForm(t *testing.T) {
	ctx := context.Background()
	const typed = "ﬁne-password-ﬁ"
	if Normalize(typed) == typed {
		t.Fatal("the test password has one form")
	}
	salt := []byte("0123456789abcdef")
	for _, c := range []struct {
		name  string
		hash  func(pw string) string
		check func(pw, h string) (bool, error)
	}{
		{"pbkdf2", func(pw string) string {
			k, _ := pbkdf2.Key(sha256.New, pw, salt, 1000, 32)
			return "$pbkdf2-sha256$1000$" + b64.EncodeToString(salt) + "$" + b64.EncodeToString(k)
		}, verifyPBKDF2},
		{"scrypt", func(pw string) string {
			k, _ := scrypt.Key([]byte(pw), salt, 16, 8, 1, 32)
			return "$scrypt$ln=4,r=8,p=1$" + b64.EncodeToString(salt) + "$" + b64.EncodeToString(k)
		}, verifyScrypt},
		{"bcrypt", func(pw string) string {
			h, _ := bcrypt.GenerateFromPassword([]byte(pw), minBcryptCost)
			return string(h)
		}, verifyBcrypt},
		{"argon2id", func(pw string) string {
			p := argonParams{memory: 8192, time: 1, threads: 1, salt: salt}
			return encodeArgon2id(p.withKey(pw))
		}, verifyArgon2id},
	} {
		t.Run(c.name, func(t *testing.T) {
			ofTyped, ofNormalized := c.hash(typed), c.hash(Normalize(typed))
			// The check of the NFKC form alone does not agree with the hash of the
			// typed form. Thus the test fails without the second check.
			if ok, err := c.check(Normalize(typed), ofTyped); err != nil || ok {
				t.Fatalf("the NFKC form agrees with the hash of the typed form: %v %v", ok, err)
			}
			if ok, err := Verify(ctx, typed, ofTyped); err != nil || !ok {
				t.Fatalf("Verify(typed, hash of the typed form) = %v %v", ok, err)
			}
			if ok, err := Verify(ctx, typed, ofNormalized); err != nil || !ok {
				t.Fatalf("Verify(typed, hash of the NFKC form) = %v %v", ok, err)
			}
			if ok, err := Verify(ctx, Normalize(typed), ofNormalized); err != nil || !ok {
				t.Fatalf("Verify(NFKC form, hash of the NFKC form) = %v %v", ok, err)
			}
			// The NFKC form does not agree with the hash of the typed form: the
			// second check is only for the typed form.
			if ok, err := Verify(ctx, Normalize(typed), ofTyped); err != nil || ok {
				t.Fatalf("Verify(NFKC form, hash of the typed form) = %v %v", ok, err)
			}
		})
	}
}

// withKey returns the parameters with the key of the password.
func (p argonParams) withKey(pw string) argonParams {
	p.key = argon2.IDKey([]byte(pw), p.salt, p.time, p.memory, p.threads, 32)
	return p
}

// TestImportedLimits makes sure that a hash with a parameter outside the limits, or
// with a syntax that is not correct, is not valid. The check and the verification
// refuse it without the calculation of the hash. Without the limits, some of these
// hashes take minutes or hours, or a very large quantity of memory. The test records
// the hash calculations of each verification and examines their parameters. It does
// not measure the time.
func TestImportedLimits(t *testing.T) {
	calculations := recordCalculations(t)
	_, _ = Verify(context.Background(), "x", Dummy())
	dummy := calculations()
	if !slices.Equal(dummy, []calculation{presentCalculation}) {
		t.Fatalf("calculations of the dummy hash %v", dummy)
	}
	salt, key := b64.EncodeToString([]byte("0123456789abcdef")), b64.EncodeToString(make([]byte, 32))
	tail := "$" + salt + "$" + key
	bcryptTail := "$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"
	for _, h := range []string{
		// bcrypt: the cost, the version and the length.
		"$2b$16" + bcryptTail, "$2b$31" + bcryptTail, "$2b$03" + bcryptTail, "$2x$05" + bcryptTail,
		"$2$05" + bcryptTail, "$2b$5" + bcryptTail, "$2b$05" + bcryptTail + "C", "$2b$05" + bcryptTail[:50],
		"$2b$05$CCCCCCCCCCCCCCCCCCCCC+E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW",
		// scrypt: N, r, p, the memory and the time.
		"$scrypt$ln=21,r=1,p=1" + tail, "$scrypt$ln=4,r=33,p=1" + tail, "$scrypt$ln=4,r=8,p=17" + tail,
		"$scrypt$ln=20,r=8,p=1" + tail, "$scrypt$ln=18,r=8,p=8" + tail, "$scrypt$ln=0,r=8,p=1" + tail,
		"$scrypt$ln=4,r=8" + tail, "$scrypt$ln=4,r=8,p=1,x=1" + tail, "$scrypt$ln=4,ln=4,r=8,p=1" + tail,
		"$scrypt$ln=04,r=8,p=1" + tail, "$scrypt$ln=+4,r=8,p=1" + tail, "$scrypt$ln=4,r=8,p=1$" + salt,
		"$scrypt$ln=4,r=8,p=1$$" + key, "$scrypt$ln=4,r=8,p=1$" + salt + "$a2V5",
		"$scrypt$ln=4,r=8,p=1$" + salt + "$" + key + "=",
		// PBKDF2: the iterations, the salt and the key.
		"$pbkdf2-sha256$5000001" + tail, "$pbkdf2-sha256$i=5000001" + tail, "$pbkdf2-sha256$0" + tail,
		"$pbkdf2-sha256$i=0" + tail, "$pbkdf2-sha256$029000" + tail, "$pbkdf2-sha256$i=1000,l=16" + tail,
		"$pbkdf2-sha256$i=1000,x=1" + tail, "$pbkdf2-sha256$l=32" + tail, "$pbkdf2-sha256$99999999999" + tail,
		"$pbkdf2-sha256$1000$$" + key, "$pbkdf2-sha256$1000$" + salt + "$" + b64.EncodeToString(make([]byte, 65)),
		"$pbkdf2-sha256$1000$" + salt, "$pbkdf2-sha256$1000$" + b64.EncodeToString(make([]byte, 1025)) + "$" + key,
		"$pbkdf2-sha1$1000" + tail, "$pbkdf2-sha512$1000" + tail,
		// Argon2id with the limits of argon2id.go.
		"$argon2id$v=19$m=1048576,t=2,p=1" + tail, "$argon2id$v=19$m=19456,t=17,p=1" + tail,
		// Other algorithms.
		"$argon2i$v=19$m=19456,t=2,p=1" + tail, "$1$saltsalt$abcdefghijklmnopqrstuv", "$6$rounds=5000$salt$key",
	} {
		if err := CheckHash(h); !errors.Is(err, ErrMalformed) {
			t.Errorf("CheckHash(%q) = %v, want ErrMalformed", h, err)
		}
		if ok, err := Verify(context.Background(), "x", h); ok || !errors.Is(err, ErrMalformed) {
			t.Errorf("Verify(%q) = %v %v", h, ok, err)
		}
		// The verification does only the check against the dummy hash: no
		// calculation with the parameters of h.
		if got := calculations(); !slices.Equal(got, dummy) {
			t.Errorf("Verify(%q): calculations %v, want %v", h, got, dummy)
		}
	}
	// The maximum values are valid.
	for _, h := range []string{
		"$2b$15" + bcryptTail, "$2a$04" + bcryptTail,
		"$scrypt$ln=18,r=8,p=4" + tail, "$scrypt$ln=20,r=2,p=4" + tail, "$scrypt$ln=1,r=32,p=16" + tail,
		"$pbkdf2-sha256$5000000" + tail, "$pbkdf2-sha256$i=5000000,l=32" + tail, "$pbkdf2-sha256$l=32,i=1" + tail,
		"$pbkdf2-sha256$1$" + b64.EncodeToString([]byte{1}) + "$" + b64.EncodeToString(make([]byte, 64)),
	} {
		if err := CheckHash(h); err != nil {
			t.Errorf("CheckHash(%q) = %v", h, err)
		}
	}
	if !strings.HasPrefix(Dummy(), "$argon2id$") || CheckHash(Dummy()) != nil {
		t.Fatal("the dummy hash is not valid")
	}
}
