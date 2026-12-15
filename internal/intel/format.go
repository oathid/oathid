// Package intel makes, signs, examines and reads intelligence bundles (record 0008).
// A bundle is a file with a header, the data and an Ed25519 signature. The document
// docs/reference/intelligence-bundles.md gives the format.
//
// The only type in this release is breached_passwords: the first 8 bytes of the
// SHA-1 hashes of breached passwords, in ascending order. The command
// "oathid intel build" makes such a bundle from a Pwned Passwords file. The server
// loads the bundles of a directory, examines each signature and finds passwords in
// the loaded bundles.
package intel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// The constants of the format.
const (
	// Magic is the start of each bundle.
	Magic = "OATHIDIB"
	// FormatVersion is the version of the format.
	FormatVersion = 1
	// HeaderSize is the size of the header in bytes.
	HeaderSize = 128
	// SignatureSize is the size of the signature at the end of the bundle.
	SignatureSize = ed25519.SignatureSize
	// TypeBreachedPasswords is the type of a list of breached passwords.
	TypeBreachedPasswords = "breached_passwords"
	// BreachedRecordSize is the size of one record of the type breached_passwords:
	// the first 8 bytes of a SHA-1 hash.
	BreachedRecordSize = 8
	// maxTypeLen is the size of the type field of the header.
	maxTypeLen = 32
	// keyIDSize is the size of a key ID in bytes.
	keyIDSize = 8
)

// The offsets of the fields of the header.
const (
	offVersion    = 8
	offHeaderSize = 10
	offRecordSize = 12
	offType       = 16
	offCreated    = 48
	offCount      = 56
	offKeyID      = 64
	offDataHash   = 72
	offReserved   = 104
)

// recordSizes gives the record size of each known type.
var recordSizes = map[string]int{TypeBreachedPasswords: BreachedRecordSize}

// header is the decoded header of a bundle.
type header struct {
	recordSize int
	typ        string
	created    time.Time
	count      uint64
	keyID      [keyIDSize]byte
	dataHash   [sha256.Size]byte
}

// encode returns the bytes of the header.
func (h header) encode() []byte {
	b := make([]byte, HeaderSize)
	copy(b, Magic)
	binary.BigEndian.PutUint16(b[offVersion:], FormatVersion)
	binary.BigEndian.PutUint16(b[offHeaderSize:], HeaderSize)
	binary.BigEndian.PutUint16(b[offRecordSize:], uint16(h.recordSize))
	copy(b[offType:offType+maxTypeLen], h.typ)
	binary.BigEndian.PutUint64(b[offCreated:], uint64(h.created.Unix()))
	binary.BigEndian.PutUint64(b[offCount:], h.count)
	copy(b[offKeyID:], h.keyID[:])
	copy(b[offDataHash:], h.dataHash[:])
	return b
}

// validType tells if s is a type name: 1 to 32 characters from a to z, 0 to 9
// and "_".
func validType(s string) bool {
	if s == "" || len(s) > maxTypeLen {
		return false
	}
	for _, c := range []byte(s) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// decodeHeader reads the header bytes. It does not examine the type or the
// signature.
func decodeHeader(b []byte) (header, error) {
	var h header
	if len(b) != HeaderSize || string(b[:len(Magic)]) != Magic {
		return h, errors.New("the file is not an intelligence bundle")
	}
	if v := binary.BigEndian.Uint16(b[offVersion:]); v != FormatVersion {
		return h, fmt.Errorf("the format version %d is not supported", v)
	}
	if n := binary.BigEndian.Uint16(b[offHeaderSize:]); n != HeaderSize {
		return h, fmt.Errorf("the header size %d is not correct", n)
	}
	if !allZero(b[offRecordSize+2:offType]) || !allZero(b[offReserved:]) {
		return h, errors.New("a reserved field of the header is not zero")
	}
	h.recordSize = int(binary.BigEndian.Uint16(b[offRecordSize:]))
	typ := b[offType : offType+maxTypeLen]
	end := bytes.IndexByte(typ, 0)
	if end < 0 {
		end = maxTypeLen
	}
	h.typ = string(typ[:end])
	if !validType(h.typ) || !allZero(typ[end:]) {
		return h, errors.New("the type field of the header is not valid")
	}
	h.created = time.Unix(int64(binary.BigEndian.Uint64(b[offCreated:])), 0).UTC()
	h.count = binary.BigEndian.Uint64(b[offCount:])
	copy(h.keyID[:], b[offKeyID:])
	copy(h.dataHash[:], b[offDataHash:])
	return h, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// signedDigest returns the message of the signature: the SHA-256 hash of the header
// bytes. The header contains the SHA-256 hash of the data, thus the signature
// covers the header and the data.
func signedDigest(headerBytes []byte) []byte {
	d := sha256.Sum256(headerBytes)
	return d[:]
}

// keyID returns the key ID of a public key: the first 8 bytes of the SHA-256 hash
// of the 32 bytes of the key.
func keyID(pub ed25519.PublicKey) [keyIDSize]byte {
	var id [keyIDSize]byte
	d := sha256.Sum256(pub)
	copy(id[:], d[:keyIDSize])
	return id
}

// KeyID returns the key ID of a public key in hexadecimal, as the logs and the
// commands show it.
func KeyID(pub ed25519.PublicKey) string {
	id := keyID(pub)
	return hex.EncodeToString(id[:])
}

// The PEM types of the key files.
const (
	pemPrivate = "PRIVATE KEY"
	pemPublic  = "PUBLIC KEY"
)

// MarshalKeys returns the PEM forms of an Ed25519 key pair: PKCS #8 for the private
// key and PKIX for the public key.
func MarshalKeys(priv ed25519.PrivateKey) (privPEM, pubPEM []byte, err error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemPrivate, Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: pemPublic, Bytes: pubDER}), nil
}

// ParsePrivateKey reads an Ed25519 private key in the PEM form of PKCS #8.
func ParsePrivateKey(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != pemPrivate {
		return nil, errors.New("the file has no PEM block " + pemPrivate)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("the private key is not an Ed25519 key")
	}
	return priv, nil
}

// parsePublicKeys reads each PEM block "PUBLIC KEY" of data. Each key must be an
// Ed25519 key.
func parsePublicKeys(data []byte) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != pemPublic {
			return nil, fmt.Errorf("the PEM block %q is not a public key", block.Type)
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		pub, ok := k.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("a public key is not an Ed25519 key")
		}
		out = append(out, pub)
	}
	if len(out) == 0 {
		return nil, errors.New("the file has no PEM block " + pemPublic)
	}
	return out, nil
}

// ReadPublicKeys reads the public keys of a comma-separated list of files. Each
// file has one or more Ed25519 public keys in the PEM form of PKIX.
func ReadPublicKeys(list string) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, p := range strings.Split(list, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		keys, err := parsePublicKeys(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, keys...)
	}
	if len(out) == 0 {
		return nil, errors.New("no public key file")
	}
	return out, nil
}
