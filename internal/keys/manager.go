package keys

import (
	"context"
	"crypto"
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

type tenantKeys struct {
	loaded  time.Time
	current *Key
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

// ErrNoKey tells that the tenant has no current signing key.
var ErrNoKey = errors.New("keys: the tenant has no current signing key")

func (m *Manager) newKey(ctx context.Context, q *store.Q, tenantID, state string, now time.Time) error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	kid := id.New(id.SigningKey)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	pub := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig"}
	pubJSON, err := pub.MarshalJSON()
	if err != nil {
		return err
	}
	k := &store.SigningKey{
		TenantID:      tenantID,
		KID:           kid,
		Alg:           string(jose.RS256),
		State:         state,
		PrivateKeyEnc: m.mk.Seal(der, tenantID+":"+kid),
		PublicJWK:     pubJSON,
	}
	if state == store.KeyCurrent {
		k.ActivatedAt = &now
	}
	return q.CreateSigningKey(ctx, k)
}

// Ensure makes a current key and a next key for the tenant if they do not exist.
// Call it in a transaction.
func (m *Manager) Ensure(ctx context.Context, q *store.Q, tenantID string) error {
	if err := q.LockSigningKeys(ctx, tenantID); err != nil {
		return err
	}
	ks, err := q.ListSigningKeys(ctx, tenantID)
	if err != nil {
		return err
	}
	hasCurrent, hasNext := false, false
	for _, k := range ks {
		hasCurrent = hasCurrent || k.State == store.KeyCurrent
		hasNext = hasNext || k.State == store.KeyNext
	}
	now := time.Now().UTC()
	if !hasCurrent {
		if err := m.newKey(ctx, q, tenantID, store.KeyCurrent, now); err != nil {
			return err
		}
	}
	if !hasNext {
		if err := m.newKey(ctx, q, tenantID, store.KeyNext, now); err != nil {
			return err
		}
	}
	m.Invalidate(tenantID)
	return nil
}

// Rotate makes the next key current, the current key previous, and a new next key.
// The previous key before the rotation becomes retired. Call it in a transaction.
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
	tk = &tenantKeys{loaded: time.Now()}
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
		if r.State == store.KeyCurrent {
			tk.current = k
		}
	}
	m.mu.Lock()
	m.cache[tenantID] = tk
	m.mu.Unlock()
	return tk, nil
}

// Current returns the current signing key of the tenant.
func (m *Manager) Current(ctx context.Context, tenantID string) (*Key, error) {
	tk, err := m.load(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if tk.current == nil {
		return nil, ErrNoKey
	}
	return tk.current, nil
}

// Published returns the next, the current and the previous keys of the tenant.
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

// Sign signs the claims as a JWT with the current key of the tenant. typ is the
// "typ" header, for example "JWT" or "at+jwt".
func (m *Manager) Sign(ctx context.Context, tenantID, typ string, claims any) (string, error) {
	k, err := m.Current(ctx, tenantID)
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
