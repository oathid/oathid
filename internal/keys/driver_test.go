package keys_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	extkeys "github.com/oathid/oathid/ext/keys"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/keys/keystest"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
	"github.com/oathid/oathid/module"
)

// memDriver is a test module that implements keys.Driver/v1. It registers itself
// with the ID keys.test.
var memDriver = keystest.Register("keys.test")

// newTenant makes a tenant with the module settings in the environment of e.
func (e *keyEnv) newTenant(slug string, mods map[string]string) (string, error) {
	ten := &store.Tenant{Slug: slug, Name: slug, Issuer: "https://" + slug + ".example", UIURL: "https://" + slug + ".example",
		Settings: store.TenantSettings{Modules: mods}}
	err := e.s.Tx(e.ctx, func(q *store.Q) error { return tenant.Create(e.ctx, q, e.km, ten) })
	return ten.ID, err
}

func newDriverEnv(t *testing.T, mods map[string]string) *keyEnv {
	t.Helper()
	s := storetest.New(t)
	e := &keyEnv{t: t, ctx: context.Background(), s: s, km: keys.NewManager(s, storetest.MasterKey(t))}
	tid, err := e.newTenant("drv", mods)
	if err != nil {
		t.Fatal(err)
	}
	e.tid = tid
	return e
}

// handles returns the stored handle of each key of the tenant, by algorithm and
// state.
func (e *keyEnv) handles() map[string][]byte {
	e.t.Helper()
	ks, err := e.s.Q().ListSigningKeys(e.ctx, e.tid)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, k := range ks {
		out[k.Alg+":"+k.State] = k.PrivateKeyEnc
	}
	return out
}

// A tenant selects the test module by its ID. The module makes the keys of the
// tenant, and the tokens of the tenant get the signatures of its signers.
func TestTenantSelectsKeyDriver(t *testing.T) {
	made := memDriver.Generated.Load()
	e := newDriverEnv(t, map[string]string{module.SlotKeyDriver: "keys.test"})
	if n := memDriver.Generated.Load() - made; n != 4 {
		t.Fatalf("the driver made %d keys, want 4", n)
	}
	for state, h := range e.handles() {
		if !bytes.HasPrefix(h, []byte(keystest.HandlePrefix)) {
			t.Fatalf("the key %s has no handle of the driver", state)
		}
	}

	for _, alg := range keys.Algorithms {
		signed := memDriver.Signatures.Load()
		tok, err := e.km.Sign(e.ctx, e.tid, alg, "JWT", map[string]any{"sub": "idn_1"})
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if memDriver.Signatures.Load() != signed+1 {
			t.Fatalf("%s: the signer of the driver did not sign", alg)
		}
		kid, err := e.verifyWithJWKS(tok, alg)
		if err != nil {
			t.Fatalf("%s: the JWKS does not verify the token: %v", alg, err)
		}
		if kid != e.states()[string(alg)+":current"] {
			t.Fatalf("%s: the token has the key %s", alg, kid)
		}
		var claims map[string]any
		if err := e.km.Verify(e.ctx, e.tid, tok, "JWT", &claims); err != nil || claims["sub"] != "idn_1" {
			t.Fatalf("%s: Verify: %v %v", alg, claims, err)
		}
	}

	// The rotation makes the new next keys with the driver of the tenant.
	made = memDriver.Generated.Load()
	e.rotate()
	if n := memDriver.Generated.Load() - made; n != 2 {
		t.Fatalf("the rotation made %d keys with the driver, want 2", n)
	}
	tok, err := e.km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{"sub": "idn_1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.verifyWithJWKS(tok, keys.DefaultAlg); err != nil {
		t.Fatal(err)
	}
}

// A tenant without a module for the slot keys.driver uses the built-in driver
// keys.local, as before the catalog: the master key encrypts its private keys.
func TestTenantWithoutModuleUsesLocalDriver(t *testing.T) {
	made := memDriver.Generated.Load()
	e := newDriverEnv(t, nil)
	if memDriver.Generated.Load() != made {
		t.Fatal("the test driver made keys for a tenant without the module")
	}
	mk := storetest.MasterKey(t)
	for state, h := range e.handles() {
		kid := e.states()[state]
		if _, err := mk.Open(h, e.tid+":"+kid); err != nil {
			t.Fatalf("the master key does not decrypt the key %s: %v", state, err)
		}
	}
	tok, err := e.km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{"sub": "idn_1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.verifyWithJWKS(tok, keys.DefaultAlg); err != nil {
		t.Fatal(err)
	}
	// The explicit ID of the built-in driver gives the same result.
	if _, err := e.newTenant("local", map[string]string{module.SlotKeyDriver: keys.LocalDriver}); err != nil {
		t.Fatal(err)
	}
	if memDriver.Generated.Load() != made {
		t.Fatal("the test driver made keys for keys.local")
	}
}

// If the binary does not have the driver of a tenant, the tenant cannot sign. The
// JWKS and the checks of the signatures do not use the driver: they continue.
func TestUnknownKeyDriver(t *testing.T) {
	e := newDriverEnv(t, map[string]string{module.SlotKeyDriver: "keys.test"})
	tok, err := e.km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{"sub": "idn_1"})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{modules}', '{"keys.driver": "keys.nothere"}') WHERE id = $1`, e.tid)
	_, err = e.km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{})
	if !errors.Is(err, module.ErrUnknownModule) || !errors.Is(err, keys.ErrDriver) {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := e.verifyWithJWKS(tok, keys.DefaultAlg); err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	var claims map[string]any
	if err := e.km.Verify(e.ctx, e.tid, tok, "JWT", &claims); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if _, err := e.newTenant("unknown", map[string]string{module.SlotKeyDriver: "keys.nothere"}); !errors.Is(err, module.ErrUnknownModule) {
		t.Fatalf("Create: %v", err)
	}
}

// A signer for a different key makes tokens that the JWKS does not verify. The
// manager refuses it.
func TestDriverSignerOfDifferentKey(t *testing.T) {
	e := newDriverEnv(t, map[string]string{module.SlotKeyDriver: "keys.test"})
	h := e.handles()
	memDriver.Swap(string(h["RS256:current"]), string(h["RS256:next"]))
	e.km.Invalidate(e.tid)
	_, err := e.km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{})
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("Sign: %v", err)
	}
}

// badDriver gives a key that does not agree with the algorithm, no handle, or a nil
// public key.
type badDriver struct{ noHandle, nilPublic bool }

func (d badDriver) Generate(context.Context, extkeys.Key) (extkeys.Generated, error) {
	if d.noHandle {
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return extkeys.Generated{Public: priv.Public()}, nil
	}
	if d.nilPublic {
		return extkeys.Generated{Public: (*rsa.PublicKey)(nil), Handle: []byte("nil")}, nil
	}
	// A P-384 key is not an RS256 key or an ES256 key.
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return extkeys.Generated{}, err
	}
	return extkeys.Generated{Public: priv.Public(), Handle: []byte("bad")}, nil
}

func (badDriver) Signer(context.Context, extkeys.Key, []byte) (crypto.Signer, error) {
	return nil, errors.New("not used")
}

func init() {
	module.Register(module.KeyDriverV1, module.Info[extkeys.Driver]{ID: "keys.test_bad", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (extkeys.Driver, error) { return badDriver{}, nil }})
	module.Register(module.KeyDriverV1, module.Info[extkeys.Driver]{ID: "keys.test_nohandle", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (extkeys.Driver, error) { return badDriver{noHandle: true}, nil }})
	module.Register(module.KeyDriverV1, module.Info[extkeys.Driver]{ID: "keys.test_nilpublic", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (extkeys.Driver, error) { return badDriver{nilPublic: true}, nil }})
	module.Register(module.KeyDriverV1, module.Info[extkeys.Driver]{ID: "keys.test_nilsigner", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (extkeys.Driver, error) { return nilSigner{keystest.New()}, nil }})
	module.Register(module.KeyDriverV1, module.Info[extkeys.Driver]{ID: "keys.test_slow", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (extkeys.Driver, error) {
			c := slow.Load()
			close(c.entered)
			<-c.start
			return keystest.New(), nil
		}})
}

// nilSigner makes keys, but gives a nil pointer as the signer.
type nilSigner struct{ *keystest.Driver }

func (nilSigner) Signer(context.Context, extkeys.Key, []byte) (crypto.Signer, error) {
	return (*rsa.PrivateKey)(nil), nil
}

// slowControl holds the channels of the driver keys.test_slow for one test:
//
//   - entered tells that the start began.
//   - start: the start ends after the test closes it.
type slowControl struct{ entered, start chan struct{} }

// slow is the slowControl of the test that runs.
var slow atomic.Pointer[slowControl]

func TestDriverWithIncorrectKey(t *testing.T) {
	e := newDriverEnv(t, nil)
	for _, c := range []struct{ slug, id, want string }{
		{"bad", "keys.test_bad", "public key of type"},
		{"nohandle", "keys.test_nohandle", "handle of 0 bytes"},
		{"nilpublic", "keys.test_nilpublic", "public key of type"},
	} {
		_, err := e.newTenant(c.slug, map[string]string{module.SlotKeyDriver: c.id})
		if !errors.Is(err, keys.ErrDriver) || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v", c.id, err)
		}
	}
	if _, err := e.km.Sign(e.ctx, e.tid, jose.ES256, "JWT", map[string]any{}); err != nil {
		t.Fatal(err)
	}
}

// A signer that is a nil pointer gives an error, not a panic.
func TestDriverNilSigner(t *testing.T) {
	e := newDriverEnv(t, map[string]string{module.SlotKeyDriver: "keys.test_nilsigner"})
	_, err := e.km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{})
	if !errors.Is(err, keys.ErrDriver) || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("Sign: %v", err)
	}
}

// The failed key driver of one tenant does not stop the keys of the other tenants.
func TestEnsureAllContinuesAfterDriverFailure(t *testing.T) {
	e := newDriverEnv(t, map[string]string{module.SlotKeyDriver: "keys.test"})
	other, err := e.newTenant("other", nil)
	if err != nil {
		t.Fatal(err)
	}
	// The two tenants lack their ES256 keys. The first tenant (the lower ID) has
	// a driver that is not in the binary.
	e.exec(`DELETE FROM signing_keys WHERE alg = 'ES256'`)
	e.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{modules}', '{"keys.driver": "keys.nothere"}') WHERE id = $1`, e.tid)
	n, err := e.km.EnsureAll(e.ctx)
	if err != nil || n != 1 {
		t.Fatalf("EnsureAll: %d %v", n, err)
	}
	if _, err := e.km.Current(e.ctx, other, jose.ES256); err != nil {
		t.Fatalf("the other tenant has no ES256 key: %v", err)
	}
}

// The slow start of one key driver does not stop the tenants of the other drivers.
func TestSlowDriverStartDoesNotBlockOtherDrivers(t *testing.T) {
	e := newDriverEnv(t, nil)
	c := &slowControl{entered: make(chan struct{}), start: make(chan struct{})}
	slow.Store(c)
	done := make(chan error, 1)
	go func() {
		_, err := e.newTenant("slow", map[string]string{module.SlotKeyDriver: "keys.test_slow"})
		done <- err
	}()
	defer func() {
		close(c.start)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	// Make sure that the other goroutine waits in the start of the slow driver.
	select {
	case <-c.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the start of keys.test_slow did not begin")
	}
	signed := make(chan error, 1)
	go func() {
		e.km.Invalidate(e.tid)
		_, err := e.km.Sign(e.ctx, e.tid, keys.DefaultAlg, "JWT", map[string]any{})
		signed <- err
	}()
	select {
	case err := <-signed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the tenant of keys.local waits for the start of keys.test_slow")
	}
}

// coreDriver is a key driver that keeps the module.Context that it gets.
type coreDriver struct {
	*keystest.Driver
	c module.Context
}

// coreDrv registers itself with the ID keys.test_core.
var coreDrv = &coreDriver{Driver: keystest.New()}

func init() {
	d := coreDrv
	module.Register(module.KeyDriverV1, module.Info[extkeys.Driver]{ID: "keys.test_core", CoreAPI: module.CoreAPIv1_2,
		New: func(c module.Context) (extkeys.Driver, error) {
			d.c = c
			return d, nil
		}})
}

// testCore gives each module an access that names the module.
type testCore struct{}

func (testCore) Access(e module.Entry) module.Access { return testAccess(e.ID) }

type testAccess string

func (a testAccess) Secret(context.Context, string, string) (string, error) { return string(a), nil }
func (a testAccess) HTTPClient() *http.Client                               { return &http.Client{} }
func (a testAccess) PII(context.Context, string, string, string) (json.RawMessage, error) {
	return nil, errors.New("not used")
}
func (a testAccess) TenantHTTPClient(context.Context, string) (*http.Client, error) {
	return nil, errors.New("not used")
}
func (a testAccess) Dial(context.Context, string, string, string) (net.Conn, error) {
	return nil, errors.New("not used")
}

// The manager gives each key driver the access of the core part for the modules.
func TestKeyDriverGetsModuleAccess(t *testing.T) {
	s := storetest.New(t)
	e := &keyEnv{t: t, ctx: context.Background(), s: s, km: keys.NewManager(s, storetest.MasterKey(t))}
	e.km.SetModuleCore(testCore{})
	if _, err := e.newTenant("core", map[string]string{module.SlotKeyDriver: "keys.test_core"}); err != nil {
		t.Fatal(err)
	}
	if v, err := coreDrv.c.Secret(e.ctx, "ten_1", "x"); err != nil || v != "keys.test_core" {
		t.Fatalf("the driver has no access: %q %v", v, err)
	}
}
