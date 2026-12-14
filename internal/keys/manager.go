package keys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// Key is a signing key of a tenant with its private key.
type Key struct {
	KID       string
	Alg       jose.SignatureAlgorithm
	State     string
	Private   crypto.Signer
	Public    jose.JSONWebKey
	CreatedAt time.Time
	Activated *time.Time
}

// ID returns the key ID. Key implements the key interfaces of zitadel/oidc.
func (k *Key) ID() string { return k.KID }

// SignatureAlgorithm returns the algorithm.
func (k *Key) SignatureAlgorithm() jose.SignatureAlgorithm { return k.Alg }

// Algorithm returns the algorithm.
func (k *Key) Algorithm() jose.SignatureAlgorithm { return k.Alg }

// Use returns "sig".
func (k *Key) Use() string { return "sig" }

// Key returns the private key for signing.
func (k *Key) Key() any { return k.Private }

// Algorithms are the signing algorithms of the tenant keys. Each tenant has a
// current, a next and a previous key for each algorithm.
var Algorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES256}

// DefaultAlg is the algorithm of a client that does not select an algorithm.
const DefaultAlg = jose.RS256

// Supported tells if alg is one of the Algorithms.
func Supported(alg string) bool {
	for _, a := range Algorithms {
		if string(a) == alg {
			return true
		}
	}
	return false
}

// AlgorithmNames returns the names of the Algorithms.
func AlgorithmNames() []string {
	out := make([]string, 0, len(Algorithms))
	for _, a := range Algorithms {
		out = append(out, string(a))
	}
	return out
}

type tenantKeys struct {
	loaded  time.Time
	current map[jose.SignatureAlgorithm]*Key
	all     []*Key
}

// Manager makes, rotates and uses the signing keys.
type Manager struct {
	store *store.Store
	mk    *MasterKey
	ttl   time.Duration

	mu    sync.Mutex
	cache map[string]*tenantKeys
}

// NewManager makes a key manager.
func NewManager(s *store.Store, mk *MasterKey) *Manager {
	return &Manager{store: s, mk: mk, ttl: 30 * time.Second, cache: map[string]*tenantKeys{}}
}

// MasterKey returns the master key, for secrets of other modules.
func (m *Manager) MasterKey() *MasterKey { return m.mk }

// ErrNoKey tells that the tenant has no current signing key for the algorithm.
var ErrNoKey = errors.New("keys: the tenant has no current signing key")

// generate makes a private key for the algorithm: RSA 2048 for RS256, P-256 for
// ES256.
func generate(alg jose.SignatureAlgorithm) (crypto.Signer, error) {
	switch alg {
	case jose.RS256:
		return rsa.GenerateKey(rand.Reader, 2048)
	case jose.ES256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return nil, fmt.Errorf("keys: the algorithm %s is not supported", alg)
}

func (m *Manager) newKey(ctx context.Context, q *store.Q, tenantID string, alg jose.SignatureAlgorithm, state string, now time.Time) error {
	priv, err := generate(alg)
	if err != nil {
		return err
	}
	kid := id.New(id.SigningKey)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	pub := jose.JSONWebKey{Key: priv.Public(), KeyID: kid, Algorithm: string(alg), Use: "sig"}
	pubJSON, err := pub.MarshalJSON()
	if err != nil {
		return err
	}
	k := &store.SigningKey{
		TenantID:      tenantID,
		KID:           kid,
		Alg:           string(alg),
		State:         state,
		PrivateKeyEnc: m.mk.Seal(der, tenantID+":"+kid),
		PublicJWK:     pubJSON,
	}
	if state == store.KeyCurrent {
		k.ActivatedAt = &now
	}
	return q.CreateSigningKey(ctx, k)
}

// Ensure makes a current key and a next key of each algorithm for the tenant if
// they do not exist. If an algorithm has a next key and no current key, the next
// key becomes current, because it is in the JWKS. Call Ensure in a
// transaction. A lock in the database makes it safe for more than one process.
func (m *Manager) Ensure(ctx context.Context, q *store.Q, tenantID string) error {
	_, err := m.ensure(ctx, q, tenantID)
	return err
}

// ensure is Ensure. It tells if it changed a key.
func (m *Manager) ensure(ctx context.Context, q *store.Q, tenantID string) (bool, error) {
	if err := q.LockSigningKeys(ctx, tenantID); err != nil {
		return false, err
	}
	ks, err := q.ListSigningKeys(ctx, tenantID)
	if err != nil {
		return false, err
	}
	has := map[string]string{} // algorithm and state to key ID
	for _, k := range ks {
		has[k.Alg+":"+k.State] = k.KID
	}
	now := time.Now().UTC()
	changed := false
	// The order is important: release 0.1 signs with its oldest current key, thus
	// OathID makes the RS256 keys before the ES256 keys.
	for _, alg := range Algorithms {
		current, next := has[string(alg)+":"+store.KeyCurrent], has[string(alg)+":"+store.KeyNext]
		if current == "" && next != "" {
			if err := q.SetSigningKeyState(ctx, tenantID, next, store.KeyCurrent, now); err != nil {
				return false, err
			}
			current, next = next, ""
			changed = true
		}
		if current == "" {
			if err := m.newKey(ctx, q, tenantID, alg, store.KeyCurrent, now); err != nil {
				return false, err
			}
			changed = true
		}
		if next == "" {
			if err := m.newKey(ctx, q, tenantID, alg, store.KeyNext, now); err != nil {
				return false, err
			}
			changed = true
		}
	}
	m.Invalidate(tenantID)
	return changed, nil
}

// EnsureAll does Ensure for each tenant that does not have a current key and a next
// key of each algorithm. An example is a tenant from release 0.1, which has no
// ES256 keys. Each process calls it at the start, and the worker calls it at an
// interval. It returns the number of tenants that got changed keys.
func (m *Manager) EnsureAll(ctx context.Context) (int, error) {
	ids, err := m.store.Q().ListTenantsWithoutKeys(ctx, AlgorithmNames())
	if err != nil {
		return 0, err
	}
	n := 0
	for _, tid := range ids {
		changed := false
		err := m.store.Tx(ctx, func(q *store.Q) error {
			var err error
			changed, err = m.ensure(ctx, q, tid)
			return err
		})
		if err != nil {
			return n, fmt.Errorf("keys: make the keys of tenant %s: %w", tid, err)
		}
		// The cache can hold the keys of a read before the commit.
		m.Invalidate(tid)
		if changed {
			n++
		}
	}
	return n, nil
}

// Rotate changes the state of the keys of each algorithm: the next key becomes
// current, the current key becomes previous, and the previous key becomes retired.
// Then it makes a new next key of each algorithm. Call it in a transaction.
func (m *Manager) Rotate(ctx context.Context, q *store.Q, tenantID string) error {
	if err := q.LockSigningKeys(ctx, tenantID); err != nil {
		return err
	}
	ks, err := q.ListSigningKeys(ctx, tenantID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, k := range ks {
		var next string
		switch k.State {
		case store.KeyPrevious:
			next = store.KeyRetired
		case store.KeyCurrent:
			next = store.KeyPrevious
		case store.KeyNext:
			next = store.KeyCurrent
		default:
			continue
		}
		if err := q.SetSigningKeyState(ctx, tenantID, k.KID, next, now); err != nil {
			return err
		}
	}
	m.Invalidate(tenantID)
	return m.Ensure(ctx, q, tenantID)
}

// Invalidate removes the cached keys of a tenant.
func (m *Manager) Invalidate(tenantID string) {
	m.mu.Lock()
	delete(m.cache, tenantID)
	m.mu.Unlock()
}

func (m *Manager) load(ctx context.Context, tenantID string) (*tenantKeys, error) {
	m.mu.Lock()
	tk, ok := m.cache[tenantID]
	m.mu.Unlock()
	if ok && time.Since(tk.loaded) < m.ttl {
		return tk, nil
	}
	rows, err := m.store.Q().ListSigningKeys(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	tk = &tenantKeys{loaded: time.Now(), current: map[jose.SignatureAlgorithm]*Key{}}
	for _, r := range rows {
		der, err := m.mk.Open(r.PrivateKeyEnc, tenantID+":"+r.KID)
		if err != nil {
			return nil, fmt.Errorf("keys: decrypt key %s: %w", r.KID, err)
		}
		pk, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, err
		}
		signer, ok := pk.(crypto.Signer)
		if !ok {
			return nil, errors.New("keys: the private key is not a signer")
		}
		var pub jose.JSONWebKey
		if err := json.Unmarshal(r.PublicJWK, &pub); err != nil {
			return nil, err
		}
		k := &Key{KID: r.KID, Alg: jose.SignatureAlgorithm(r.Alg), State: r.State, Private: signer, Public: pub,
			CreatedAt: r.CreatedAt, Activated: r.ActivatedAt}
		tk.all = append(tk.all, k)
		// The rows are in the order of creation, the newest first. If an algorithm
		// has two current keys, the oldest key applies, as in release 0.1.
		if r.State == store.KeyCurrent {
			tk.current[k.Alg] = k
		}
	}
	m.mu.Lock()
	m.cache[tenantID] = tk
	m.mu.Unlock()
	return tk, nil
}

// Current returns the current signing key of the tenant for the algorithm.
func (m *Manager) Current(ctx context.Context, tenantID string, alg jose.SignatureAlgorithm) (*Key, error) {
	tk, err := m.load(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	k := tk.current[alg]
	if k == nil {
		return nil, ErrNoKey
	}
	return k, nil
}

// Published returns the next, the current and the previous keys of the tenant, for
// each algorithm.
func (m *Manager) Published(ctx context.Context, tenantID string) ([]*Key, error) {
	tk, err := m.load(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return tk.all, nil
}

// JWKS returns the public keys of the tenant as a JWK Set.
func (m *Manager) JWKS(ctx context.Context, tenantID string) (jose.JSONWebKeySet, error) {
	ks, err := m.Published(ctx, tenantID)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
	for _, k := range ks {
		set.Keys = append(set.Keys, k.Public)
	}
	return set, nil
}

// Sign signs the claims as a JWT with the current key of the tenant for the
// algorithm. typ is the "typ" header: for example "JWT" or "at+jwt".
func (m *Manager) Sign(ctx context.Context, tenantID string, alg jose.SignatureAlgorithm, typ string, claims any) (string, error) {
	k, err := m.Current(ctx, tenantID, alg)
	if errors.Is(err, ErrNoKey) {
		// The cache can be older than the keys that a different process made. Read
		// the keys again.
		m.Invalidate(tenantID)
		k, err = m.Current(ctx, tenantID, alg)
	}
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: k.Alg, Key: jose.JSONWebKey{Key: k.Private, KeyID: k.KID}}, opts)
	if err != nil {
		return "", err
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// ErrInvalidToken tells that the signature of a token is not valid.
var ErrInvalidToken = errors.New("keys: the token is not valid")

// Verify does a check of the signature of a JWT with the published keys of the
// tenant. If typ is not empty, the "typ" header must be equal to it. It writes the
// claims into out. The caller must do a check of the claims.
func (m *Manager) Verify(ctx context.Context, tenantID, token, typ string, out any) error {
	jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil || len(jws.Signatures) != 1 {
		return ErrInvalidToken
	}
	h := jws.Signatures[0].Header
	if typ != "" {
		if got, _ := h.ExtraHeaders[jose.HeaderType].(string); got != typ {
			return ErrInvalidToken
		}
	}
	ks, err := m.Published(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, k := range ks {
		if k.KID != h.KeyID {
			continue
		}
		// The algorithm of the header must be the algorithm of the key.
		if jose.SignatureAlgorithm(h.Algorithm) != k.Alg {
			return ErrInvalidToken
		}
		payload, err := jws.Verify(k.Public.Key)
		if err != nil {
			return ErrInvalidToken
		}
		if err := json.Unmarshal(payload, out); err != nil {
			return ErrInvalidToken
		}
		return nil
	}
	return ErrInvalidToken
}
