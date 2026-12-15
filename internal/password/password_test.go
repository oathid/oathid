package password

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

func TestHashIsArgon2id(t *testing.T) {
	ctx := context.Background()
	h, err := Hash(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("hash %q", h)
	}
	p, err := parseArgon2id(h)
	if err != nil || len(p.salt) != ArgonSaltLen || len(p.key) != ArgonKeyLen {
		t.Fatalf("parse %+v %v", p, err)
	}
	// Each hash has its own salt.
	if h2, _ := Hash(ctx, "correct horse battery staple"); h2 == h {
		t.Fatal("two hashes are equal")
	}
	for pw, want := range map[string]bool{"correct horse battery staple": true, "correct horse battery stapl": false, "": false} {
		got, err := Verify(ctx, pw, h)
		if err != nil || got != want {
			t.Fatalf("Verify(%q) = %v %v, want %v", pw, got, err, want)
		}
	}
	if NeedsRehash(h) {
		t.Fatal("a hash with the present parameters needs a rehash")
	}
}

// TestNormalization uses passwords whose NFC and NFKC forms are different: the
// ligature "ﬁ" (U+FB01) and full-width letters.
func TestNormalization(t *testing.T) {
	ctx := context.Background()
	typed := "ﬁｎｅ ｐａｓｓｗｏｒｄ ﬁ"
	if norm.NFC.String(typed) == norm.NFKC.String(typed) {
		t.Fatal("the test password has one form")
	}
	if Normalize(typed) != "fine password fi" {
		t.Fatalf("Normalize = %q", Normalize(typed))
	}
	// The length is in code points after NFKC: each ligature counts as 2.
	if n := Length(typed); n != 16 {
		t.Fatalf("Length = %d, want 16", n)
	}
	if n := len([]rune(norm.NFC.String(typed))); n != 14 {
		t.Fatalf("NFC length %d", n)
	}
	h, err := Hash(ctx, typed)
	if err != nil {
		t.Fatal(err)
	}
	// The hash is of the NFKC form. Thus each form of the password agrees with it.
	for _, pw := range []string{typed, norm.NFC.String(typed), norm.NFD.String(typed), "fine password fi"} {
		if ok, err := Verify(ctx, pw, h); err != nil || !ok {
			t.Fatalf("Verify(%q) = %v %v", pw, ok, err)
		}
	}
	key := argon2.IDKey([]byte("fine password fi"), mustParse(t, h).salt, ArgonTime, ArgonMemory, ArgonThreads, ArgonKeyLen)
	if string(key) != string(mustParse(t, h).key) {
		t.Fatal("the hash is not the hash of the NFKC form")
	}
}

func mustParse(t *testing.T, h string) argonParams {
	t.Helper()
	p, err := parseArgon2id(h)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestVerifyReadsTheParameters makes sure that a hash with different parameters stays
// valid, and that it needs a rehash.
func TestVerifyReadsTheParameters(t *testing.T) {
	salt := []byte("0123456789abcdef")
	old := argonParams{memory: 8192, time: 1, threads: 2, salt: salt}
	old.key = argon2.IDKey([]byte("an older password hash"), salt, old.time, old.memory, old.threads, 24)
	h := encodeArgon2id(old)
	ok, err := Verify(context.Background(), "an older password hash", h)
	if err != nil || !ok {
		t.Fatalf("Verify = %v %v", ok, err)
	}
	if !NeedsRehash(h) {
		t.Fatal("a hash with other parameters needs no rehash")
	}
	for _, h := range []string{"$2b$12$abcdefghijklmnopqrstuuJ0hp0pZ2iQ5jkGq9aE7zcPj4Y3bQ1W", "$pbkdf2-sha256$29000$c2FsdA$aGFzaA", "plain", ""} {
		if _, err := Verify(context.Background(), "x", h); !errors.Is(err, ErrMalformed) {
			t.Fatalf("Verify(%q) err %v", h, err)
		}
		if !NeedsRehash(h) {
			t.Fatalf("NeedsRehash(%q) = false", h)
		}
	}
}

func TestMalformedArgon2id(t *testing.T) {
	salt, key := b64.EncodeToString([]byte("0123456789abcdef")), b64.EncodeToString(make([]byte, 32))
	for _, h := range []string{
		"$argon2id$v=16$m=19456,t=2,p=1$" + salt + "$" + key,
		"$argon2id$m=19456,t=2,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=19456,t=2$" + salt + "$" + key,
		"$argon2id$v=19$m=19456,t=2,p=1,x=1$" + salt + "$" + key,
		"$argon2id$v=19$m=19456,t=2,t=2$" + salt + "$" + key,
		"$argon2id$v=19$m=999999999,t=2,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=19456,t=99,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=19456,t=0,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=19456,t=2,p=0$" + salt + "$" + key,
		"$argon2id$v=19$m=19456,t=2,p=300$" + salt + "$" + key,
		"$argon2id$v=19$m=4,t=2,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=19456,t=2,p=1$" + salt + "=$" + key,
		"$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$" + key,
		"$argon2id$v=19$m=19456,t=2,p=1$" + salt + "$a2V5",
		"$argon2id$v=19$m=19456,t=2,p=1$" + salt,
		"$argon2i$v=19$m=19456,t=2,p=1$" + salt + "$" + key,
	} {
		if _, err := parseArgon2id(h); !errors.Is(err, ErrMalformed) {
			t.Errorf("parse(%q) err %v", h, err)
		}
		if ok, err := Verify(context.Background(), "x", h); ok || err == nil {
			t.Errorf("Verify(%q) = %v %v", h, ok, err)
		}
		if !NeedsRehash(h) {
			t.Errorf("NeedsRehash(%q) = false", h)
		}
	}
}

func TestDummy(t *testing.T) {
	d := Dummy()
	if d != Dummy() || NeedsRehash(d) {
		t.Fatalf("dummy %q", d)
	}
	if ok, err := Verify(context.Background(), "", d); ok || err != nil {
		t.Fatalf("Verify = %v %v", ok, err)
	}
}

// TestSlotsWaitForTheContext makes sure that a hash waits for a free slot, and that
// it stops when the context ends.
func TestSlotsWaitForTheContext(t *testing.T) {
	for i := 0; i < cap(slots); i++ {
		slots <- struct{}{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, herr := Hash(ctx, "a password")
	_, verr := Verify(ctx, "a password", Dummy())
	for i := 0; i < cap(slots); i++ {
		<-slots
	}
	if !errors.Is(herr, context.Canceled) || !errors.Is(verr, context.Canceled) {
		t.Fatalf("errors %v %v", herr, verr)
	}
}

func TestNoList(t *testing.T) {
	var c BreachedChecker = NoList{}
	if b, err := c.Breached(context.Background(), "password", "password"); b || err != nil {
		t.Fatalf("%v %v", b, err)
	}
}

// TestMalformedTakesTheTime makes sure that a hash that is not valid takes the time of
// a verification. Thus the response time does not show an account with such a hash.
func TestMalformedTakesTheTime(t *testing.T) {
	ctx := context.Background()
	Dummy()
	fastest := func(h string) time.Duration {
		best := time.Hour
		for i := 0; i < 3; i++ {
			start := time.Now()
			_, _ = Verify(ctx, "a password", h)
			best = min(best, time.Since(start))
		}
		return best
	}
	valid := fastest(Dummy())
	for _, h := range []string{"$argon2id$v=19$m=1,t=1,p=1$c2FsdA$a2V5", "$2b$12$abcdefghijklmnopqrstuu", ""} {
		if got := fastest(h); got < valid/3 {
			t.Errorf("Verify(%q) took %v, a valid hash %v", h, got, valid)
		}
	}
}
