package keys_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

type keyEnv struct {
	t   *testing.T
	ctx context.Context
	s   *store.Store
	km  *keys.Manager
	tid string
}

func newKeyEnv(t *testing.T) *keyEnv {
	t.Helper()
	s := storetest.New(t)
	e := &keyEnv{t: t, ctx: context.Background(), s: s, km: keys.NewManager(s, storetest.MasterKey(t))}
	ten := &store.Tenant{Slug: "keys", Name: "Keys", Issuer: "https://id.keys.example", UIURL: "https://id.keys.example"}
	if err := s.Tx(e.ctx, func(q *store.Q) error { return tenant.Create(e.ctx, q, e.km, ten) }); err != nil {
		t.Fatal(err)
	}
	e.tid = ten.ID
	return e
}

// states returns the key IDs of the tenant by algorithm and state.
func (e *keyEnv) states() map[string]string {
	e.t.Helper()
	ks, err := e.s.Q().ListSigningKeys(e.ctx, e.tid)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]string{}
	for _, k := range ks {
		key := k.Alg + ":" + k.State
		if _, dup := out[key]; dup {
			e.t.Fatalf("two keys with %s", key)
		}
		out[key] = k.KID
	}
	return out
}

func (e *keyEnv) rotate() {
	e.t.Helper()
	if err := e.s.Tx(e.ctx, func(q *store.Q) error { return e.km.Rotate(e.ctx, q, e.tid) }); err != nil {
		e.t.Fatal(err)
	}
	e.km.Invalidate(e.tid)
}

func (e *keyEnv) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.s.Pool().Exec(e.ctx, sql, args...); err != nil {
		e.t.Fatal(err)
	}
	e.km.Invalidate(e.tid)
}

// verifyWithJWKS does a check of the token with the JWKS of the tenant, as a client
// does, and returns the key ID of the token.
func (e *keyEnv) verifyWithJWKS(token string, alg jose.SignatureAlgorithm) (string, error) {
	e.t.Helper()
	jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{alg})
	if err != nil {
		return "", err
	}
	set, err := e.km.JWKS(e.ctx, e.tid)
	if err != nil {
		e.t.Fatal(err)
	}
	kid := jws.Signatures[0].Header.KeyID
	ks := set.Key(kid)
	if len(ks) != 1 {
		return kid, errors.New("the JWKS does not have the key")
	}
	_, err = jws.Verify(ks[0].Key)
	return kid, err
}

func TestTenantHasKeysOfEachAlgorithm(t *testing.T) {
	e := newKeyEnv(t)
	st := e.states()
	for _, want := range []string{"RS256:current", "RS256:next", "ES256:current", "ES256:next"} {
		if st[want] == "" {
			t.Fatalf("no key %s: %v", want, st)
		}
	}
	if len(st) != 4 {
		t.Fatalf("keys %v", st)
	}
	set, err := e.km.JWKS(e.ctx, e.tid)
	if err != nil {
		t.Fatal(err)
	}
	kty := map[string]int{}
	for _, k := range set.Keys {
		raw, _ := k.MarshalJSON()
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		if _, ok := m["d"]; ok || !k.IsPublic() {
			t.Fatal("the JWKS has a private key")
		}
		if m["use"] != "sig" {
			t.Fatalf("key %v", m)
		}
		switch m["alg"] {
		case "RS256":
			if m["kty"] != "RSA" {
				t.Fatalf("key %v", m)
			}
		case "ES256":
			if m["kty"] != "EC" || m["crv"] != "P-256" {
				t.Fatalf("key %v", m)
			}
		default:
			t.Fatalf("key %v", m)
		}
		kty[m["alg"].(string)]++
	}
	if kty["RS256"] != 2 || kty["ES256"] != 2 {
		t.Fatalf("JWKS algorithms %v", kty)
	}
}

func TestPrivateKeysAreEncrypted(t *testing.T) {
	e := newKeyEnv(t)
	ks, err := e.s.Q().ListSigningKeys(e.ctx, e.tid)
	if err != nil {
		t.Fatal(err)
	}
	mk := storetest.MasterKey(t)
	for _, k := range ks {
		if _, err := x509.ParsePKCS8PrivateKey(k.PrivateKeyEnc); err == nil {
			t.Fatalf("the %s key %s is not encrypted", k.Alg, k.KID)
		}
		// The AAD (tenant ID and key ID) binds the ciphertext to its key.
		if _, err := mk.Open(k.PrivateKeyEnc, e.tid+":other"); err == nil {
			t.Fatalf("the %s key opens with the wrong additional data", k.Alg)
		}
		der, err := mk.Open(k.PrivateKeyEnc, e.tid+":"+k.KID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x509.ParsePKCS8PrivateKey(der); err != nil {
			t.Fatalf("the %s key: %v", k.Alg, err)
		}
	}
}

func TestSignWithEachAlgorithm(t *testing.T) {
	e := newKeyEnv(t)
	st := e.states()
	for _, alg := range keys.Algorithms {
		tok, err := e.km.Sign(e.ctx, e.tid, alg, "at+jwt", map[string]any{"sub": "x"})
		if err != nil {
			t.Fatal(err)
		}
		kid, err := e.verifyWithJWKS(tok, alg)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if kid != st[string(alg)+":current"] {
			t.Fatalf("%s: the token has the key %s, want the current key", alg, kid)
		}
		var claims map[string]any
		if err := e.km.Verify(e.ctx, e.tid, tok, "at+jwt", &claims); err != nil || claims["sub"] != "x" {
			t.Fatalf("%s: verify: %v %v", alg, err, claims)
		}
	}
	if _, err := e.km.Sign(e.ctx, e.tid, jose.HS256, "JWT", map[string]any{}); err == nil {
		t.Fatal("sign with HS256 must fail")
	}
}

// TestVerifyRefusesAlgorithmOfOtherKey: a token must have the algorithm of the key
// that its kid identifies.
func TestVerifyRefusesAlgorithmOfOtherKey(t *testing.T) {
	e := newKeyEnv(t)
	st := e.states()
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, kid := range []string{st["ES256:current"], st["RS256:current"]} {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: other, KeyID: kid}},
			(&jose.SignerOptions{}).WithType("at+jwt"))
		if err != nil {
			t.Fatal(err)
		}
		obj, err := signer.Sign([]byte(`{"sub":"x"}`))
		if err != nil {
			t.Fatal(err)
		}
		tok, _ := obj.CompactSerialize()
		var claims map[string]any
		if err := e.km.Verify(e.ctx, e.tid, tok, "at+jwt", &claims); !errors.Is(err, keys.ErrInvalidToken) {
			t.Fatalf("kid %s: err = %v, want ErrInvalidToken", kid, err)
		}
	}
}

func TestRotateKeepsPreviousECKey(t *testing.T) {
	e := newKeyEnv(t)
	before := e.states()
	tok, err := e.km.Sign(e.ctx, e.tid, jose.ES256, "JWT", map[string]any{"sub": "x"})
	if err != nil {
		t.Fatal(err)
	}
	e.rotate()
	after := e.states()
	for _, alg := range []string{"RS256", "ES256"} {
		if after[alg+":previous"] != before[alg+":current"] || after[alg+":current"] != before[alg+":next"] ||
			after[alg+":next"] == "" || after[alg+":next"] == before[alg+":next"] {
			t.Fatalf("%s: before %v, after %v", alg, before, after)
		}
	}
	// The JWKS keeps the previous EC key, thus the token stays valid.
	if kid, err := e.verifyWithJWKS(tok, jose.ES256); err != nil || kid != after["ES256:previous"] {
		t.Fatalf("after one rotation: kid %s, %v", kid, err)
	}
	var claims map[string]any
	if err := e.km.Verify(e.ctx, e.tid, tok, "JWT", &claims); err != nil {
		t.Fatal(err)
	}
	// A new token has the new current EC key.
	tok2, err := e.km.Sign(e.ctx, e.tid, jose.ES256, "JWT", map[string]any{"sub": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if kid, err := e.verifyWithJWKS(tok2, jose.ES256); err != nil || kid != after["ES256:current"] {
		t.Fatalf("new token: kid %s, %v", kid, err)
	}
	// The second rotation retires the key.
	e.rotate()
	if _, err := e.verifyWithJWKS(tok, jose.ES256); err == nil {
		t.Fatal("the token is valid after the second rotation")
	}
	if err := e.km.Verify(e.ctx, e.tid, tok, "JWT", &claims); !errors.Is(err, keys.ErrInvalidToken) {
		t.Fatalf("verify after the second rotation: %v", err)
	}
}

// TestRotateWithoutNextKey: a rotation also changes the keys of an algorithm
// without a next key.
func TestRotateWithoutNextKey(t *testing.T) {
	e := newKeyEnv(t)
	before := e.states()
	e.exec(`DELETE FROM signing_keys WHERE tenant_id = $1 AND alg = 'ES256' AND state = 'next'`, e.tid)
	e.rotate()
	after := e.states()
	if after["ES256:previous"] != before["ES256:current"] || after["ES256:current"] == "" ||
		after["ES256:current"] == before["ES256:current"] || after["ES256:next"] == "" {
		t.Fatalf("before %v, after %v", before, after)
	}
	if after["RS256:current"] != before["RS256:next"] {
		t.Fatalf("RS256: before %v, after %v", before, after)
	}
}

// TestEnsurePromotesNextKey: if an algorithm has a next key and no current key, the
// next key becomes current, because it is in the JWKS.
func TestEnsurePromotesNextKey(t *testing.T) {
	e := newKeyEnv(t)
	before := e.states()
	e.exec(`UPDATE signing_keys SET state = 'previous' WHERE tenant_id = $1 AND alg = 'ES256' AND state = 'current'`, e.tid)
	if n, err := e.km.EnsureAll(e.ctx); err != nil || n != 1 {
		t.Fatalf("EnsureAll: %d %v", n, err)
	}
	after := e.states()
	if after["ES256:current"] != before["ES256:next"] || after["ES256:next"] == "" ||
		after["ES256:next"] == before["ES256:next"] || after["ES256:previous"] != before["ES256:current"] {
		t.Fatalf("before %v, after %v", before, after)
	}
	if after["RS256:current"] != before["RS256:current"] || after["RS256:next"] != before["RS256:next"] {
		t.Fatalf("RS256: before %v, after %v", before, after)
	}
}

// TestEnsureAllAddsMissingKeys: a tenant of release 0.1 has RS256 keys only. Each
// process makes the missing keys at the start. Two processes at the same time make
// one set of keys.
func TestEnsureAllAddsMissingKeys(t *testing.T) {
	e := newKeyEnv(t)
	rs := e.states()
	e.exec(`DELETE FROM signing_keys WHERE tenant_id = $1 AND alg = 'ES256'`, e.tid)
	if _, err := e.km.Current(e.ctx, e.tid, jose.ES256); !errors.Is(err, keys.ErrNoKey) {
		t.Fatalf("Current(ES256) = %v, want ErrNoKey", err)
	}
	managers := []*keys.Manager{e.km, keys.NewManager(e.s, storetest.MasterKey(t)), keys.NewManager(e.s, storetest.MasterKey(t))}
	var wg sync.WaitGroup
	errs := make([]error, len(managers))
	counts := make([]int, len(managers))
	for i, m := range managers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			counts[i], errs[i] = m.EnsureAll(e.ctx)
		}()
	}
	wg.Wait()
	made := 0
	for i, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
		made += counts[i]
	}
	// One process made the keys. The other processes found them.
	if made != 1 {
		t.Fatalf("EnsureAll counts %v", counts)
	}
	st := e.states() // states fails on two keys of one algorithm and state.
	if len(st) != 4 || st["ES256:current"] == "" || st["ES256:next"] == "" ||
		st["RS256:current"] != rs["RS256:current"] || st["RS256:next"] != rs["RS256:next"] {
		t.Fatalf("keys %v", st)
	}
	if n, err := e.km.EnsureAll(e.ctx); err != nil || n != 0 {
		t.Fatalf("second EnsureAll: %d %v", n, err)
	}
	// The cache of a manager can be older than the new keys. Sign then reads the
	// keys again.
	tok, err := e.km.Sign(e.ctx, e.tid, jose.ES256, "JWT", map[string]any{"sub": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if kid, err := e.verifyWithJWKS(tok, jose.ES256); err != nil || kid != st["ES256:current"] {
		t.Fatalf("kid %s, %v", kid, err)
	}
}

// TestSignWithoutKey: Sign does not make keys. Without a key of the algorithm, it
// returns ErrNoKey.
func TestSignWithoutKey(t *testing.T) {
	e := newKeyEnv(t)
	e.exec(`DELETE FROM signing_keys WHERE tenant_id = $1 AND alg = 'ES256'`, e.tid)
	if _, err := e.km.Sign(e.ctx, e.tid, jose.ES256, "JWT", map[string]any{"sub": "x"}); !errors.Is(err, keys.ErrNoKey) {
		t.Fatalf("Sign(ES256) = %v, want ErrNoKey", err)
	}
	if st := e.states(); st["ES256:current"] != "" || st["ES256:next"] != "" {
		t.Fatalf("keys %v", st)
	}
	if _, err := e.km.Sign(e.ctx, e.tid, jose.RS256, "JWT", map[string]any{"sub": "x"}); err != nil {
		t.Fatal(err)
	}
}

// TestEnsureWaitsForLock: a second process waits for the lock of the first process.
// Then it sees the keys of the first process and makes no keys.
func TestEnsureWaitsForLock(t *testing.T) {
	e := newKeyEnv(t)
	e.exec(`DELETE FROM signing_keys WHERE tenant_id = $1 AND alg = 'ES256'`, e.tid)
	other := keys.NewManager(e.s, storetest.MasterKey(t))
	done := make(chan error, 1)
	var made int
	err := e.s.Tx(e.ctx, func(q *store.Q) error {
		// The first process holds the lock and has new keys that are not committed.
		if err := e.km.Ensure(e.ctx, q, e.tid); err != nil {
			return err
		}
		go func() {
			var err error
			made, err = other.EnsureAll(e.ctx)
			done <- err
		}()
		select {
		case err := <-done:
			return fmt.Errorf("the second process did not wait for the lock: %v", err)
		case <-time.After(300 * time.Millisecond):
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The second process found the tenant before the commit, but it made no keys.
	if made != 0 {
		t.Fatalf("the second process tells that it made keys for %d tenants", made)
	}
	if st := e.states(); len(st) != 4 {
		t.Fatalf("keys %v", st)
	}
}
