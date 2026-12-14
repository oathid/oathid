// Package keys makes, rotates and uses the signing keys of each tenant. The key
// driver of the tenant (keys.Driver/v1) keeps the private keys. The built-in driver
// keys.local encrypts the private keys with a master key from a file.
package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// MasterKey encrypts private keys and secrets with AES-256-GCM.
type MasterKey struct {
	aead cipher.AEAD
}

// devMasterKey is the fixed master key of the dev role. Do not use it in production.
const devMasterKey = "oathid-dev-master-key-do-not-use-in-production"

// LoadMasterKey reads the master key file. The file holds 32 bytes as raw bytes, as
// 64 hex characters or as Base64. If path is empty and dev is true, it uses the
// fixed dev key.
func LoadMasterKey(path string, dev bool) (*MasterKey, error) {
	if path == "" {
		if !dev {
			return nil, errors.New("OATHID_MASTER_KEY_FILE is not set: make a key with 'openssl rand -base64 32 > master.key'")
		}
		sum := sha256.Sum256([]byte(devMasterKey))
		return NewMasterKey(sum[:])
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the master key file: %w", err)
	}
	key, err := decodeKey(raw)
	if err != nil {
		return nil, err
	}
	return NewMasterKey(key)
}

func decodeKey(raw []byte) ([]byte, error) {
	if len(raw) == 32 {
		return raw, nil
	}
	s := strings.TrimSpace(string(raw))
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("the master key file must hold 32 bytes: raw, 64 hex characters or Base64")
}

// NewMasterKey makes a master key from 32 bytes.
func NewMasterKey(key []byte) (*MasterKey, error) {
	if len(key) != 32 {
		return nil, errors.New("the master key must have 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &MasterKey{aead: aead}, nil
}

// Seal encrypts plaintext. The additional data binds the ciphertext to its use, for
// example the tenant ID and the key ID.
func (m *MasterKey) Seal(plaintext []byte, additional string) []byte {
	nonce := make([]byte, m.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return m.aead.Seal(nonce, nonce, plaintext, []byte(additional))
}

// Open decrypts a ciphertext from Seal.
func (m *MasterKey) Open(ciphertext []byte, additional string) ([]byte, error) {
	n := m.aead.NonceSize()
	if len(ciphertext) < n {
		return nil, errors.New("keys: ciphertext is too short")
	}
	return m.aead.Open(nil, ciphertext[:n], ciphertext[n:], []byte(additional))
}
