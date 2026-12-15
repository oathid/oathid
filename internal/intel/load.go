package intel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	// Pwned Passwords uses SHA-1. Here the hash is a lookup key, not a protection.
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// indexBits is the number of the first bits of a record that select an entry of the
// index. The index has 2^20+1 entries of 8 bytes: 8 MiB for each bundle.
const indexBits = 20

// scanRecords is the maximum number of records that a lookup reads in one step: 32
// KiB. A range of the index has approximately 1,900 records for 2 billion records,
// thus a lookup in a full list reads the file one time. A larger range gets a binary
// search with reads of one record first.
const scanRecords = 4096

// verifyBuffer is the size of each read of the signature check.
const verifyBuffer = 1 << 20

// ErrSignature tells that the signature of a bundle is not valid.
var ErrSignature = errors.New("the signature is not valid")

// Bundle is a loaded bundle. Its lookups read the file with ReadAt. Only the index
// is in memory.
type Bundle struct {
	f *os.File
	// r reads the records. It is f, except in the tests.
	r io.ReaderAt
	// name is the file name, for the log.
	name string
	// size and modTime are the values of the file at the examination.
	size    int64
	modTime time.Time
	typ     string
	created time.Time
	count   uint64
	keyID   string
	// index[i] is the number of records with first bits that are less than i. Thus
	// the records with the first bits i are from index[i] to index[i+1].
	index []uint64
}

// Type returns the type of the bundle.
func (b *Bundle) Type() string { return b.typ }

// Count returns the number of records.
func (b *Bundle) Count() uint64 { return b.count }

// Created returns the creation time of the bundle.
func (b *Bundle) Created() time.Time { return b.created }

// KeyID returns the key ID of the signing key.
func (b *Bundle) KeyID() string { return b.keyID }

// Close closes the file of the bundle.
func (b *Bundle) Close() error { return b.f.Close() }

// Open examines a bundle and loads it. It reads the full file. It examines the
// signature of the header with the public key of the key ID of the header. It
// examines the SHA-256 hash of the data. It also makes sure that the records are in
// ascending order, and makes the index. A bundle of an unknown type does not load.
func Open(ctx context.Context, path string, keys []ed25519.PublicKey) (*Bundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	b, err := open(ctx, f, keys)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return b, nil
}

func open(ctx context.Context, f *os.File, keys []ed25519.PublicKey) (*Bundle, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	hb := make([]byte, HeaderSize)
	if _, err := f.ReadAt(hb, 0); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is not an intelligence bundle")
		}
		return nil, err
	}
	h, err := decodeHeader(hb)
	if err != nil {
		return nil, err
	}
	size, ok := recordSizes[h.typ]
	if !ok {
		return nil, fmt.Errorf("the type %q is not known", h.typ)
	}
	if h.recordSize != size {
		return nil, fmt.Errorf("the record size %d is not correct for the type %s", h.recordSize, h.typ)
	}
	if h.count == 0 {
		return nil, errors.New("the bundle has no records")
	}
	dataLen := fi.Size() - HeaderSize - SignatureSize
	if dataLen < 0 || h.count > uint64(dataLen)/uint64(size) || uint64(dataLen) != h.count*uint64(size) {
		return nil, errors.New("the file size does not agree with the number of records")
	}
	// The signature of the header first: it is fast, and it finds an incorrect key
	// before the read of the data.
	sig := make([]byte, SignatureSize)
	if _, err := f.ReadAt(sig, HeaderSize+dataLen); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(h.keyID[:])
	found, valid := false, false
	for _, k := range keys {
		if keyID(k) != h.keyID {
			continue
		}
		found = true
		if ed25519.Verify(k, signedDigest(hb), sig) {
			valid = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("no public key has the key ID %s", id)
	}
	if !valid {
		return nil, ErrSignature
	}
	index, err := verifyData(ctx, io.NewSectionReader(f, HeaderSize, dataLen), h)
	if err != nil {
		return nil, err
	}
	return &Bundle{f: f, r: f, name: filepath.Base(f.Name()), size: fi.Size(), modTime: fi.ModTime(),
		typ: h.typ, created: h.created, count: h.count, keyID: id, index: index}, nil
}

// verifyData reads the data of a bundle of the type breached_passwords. It returns
// the index. It returns ErrSignature if the SHA-256 hash of the data is not the
// hash of the header.
func verifyData(ctx context.Context, r io.Reader, h header) ([]uint64, error) {
	counts := make([]uint64, 1<<indexBits+1)
	digest := sha256.New()
	buf := make([]byte, verifyBuffer)
	var prev uint64
	var n uint64
	ordered := true
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		got, err := io.ReadFull(r, buf)
		if got > 0 {
			chunk := buf[:got]
			digest.Write(chunk)
			for i := 0; i+BreachedRecordSize <= len(chunk); i += BreachedRecordSize {
				v := binary.BigEndian.Uint64(chunk[i:])
				if n > 0 && v <= prev {
					ordered = false
				}
				prev = v
				n++
				counts[v>>(64-indexBits)+1]++
			}
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	// A change of the data is a signature error, also if it changes the order.
	if n != h.count || !bytes.Equal(digest.Sum(nil), h.dataHash[:]) {
		return nil, ErrSignature
	}
	if !ordered {
		return nil, errors.New("the records are not in ascending order")
	}
	for i := 1; i < len(counts); i++ {
		counts[i] += counts[i-1]
	}
	return counts, nil
}

// changed tells if the file is different from the file at the examination, for
// example after a copy over the loaded file. Then the index does not agree with the
// data, and the data has no examined signature.
func (b *Bundle) changed() bool {
	fi, err := b.f.Stat()
	return err != nil || fi.Size() != b.size || !fi.ModTime().Equal(b.modTime)
}

// offset returns the offset of the record i in the file.
func offset(i uint64) int64 { return HeaderSize + int64(i)*BreachedRecordSize }

// contains tells if the bundle has the record key.
func (b *Bundle) contains(key uint64) (bool, error) {
	bucket := key >> (64 - indexBits)
	lo, hi := b.index[bucket], b.index[bucket+1]
	var one [BreachedRecordSize]byte
	for hi-lo > scanRecords {
		mid := lo + (hi-lo)/2
		if _, err := b.r.ReadAt(one[:], offset(mid)); err != nil {
			return false, err
		}
		v := binary.BigEndian.Uint64(one[:])
		switch {
		case v == key:
			return true, nil
		case v < key:
			lo = mid + 1
		default:
			hi = mid
		}
	}
	if lo == hi {
		return false, nil
	}
	buf := make([]byte, (hi-lo)*BreachedRecordSize)
	if _, err := b.r.ReadAt(buf, offset(lo)); err != nil {
		return false, err
	}
	n := len(buf) / BreachedRecordSize
	i := sort.Search(n, func(i int) bool { return binary.BigEndian.Uint64(buf[i*BreachedRecordSize:]) >= key })
	return i < n && binary.BigEndian.Uint64(buf[i*BreachedRecordSize:]) == key, nil
}

// recordOf returns the record of a password: the first 8 bytes of the SHA-1 hash
// of its UTF-8 bytes.
func recordOf(p string) uint64 {
	d := sha1.Sum([]byte(p))
	return binary.BigEndian.Uint64(d[:BreachedRecordSize])
}

// Set is the set of the loaded bundles. More than one goroutine can use it at the
// same time. The zero value has no bundles.
type Set struct {
	mu      sync.RWMutex
	bundles []*Bundle
}

// Add adds a loaded bundle to the set.
func (s *Set) Add(b *Bundle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bundles = append(s.bundles, b)
}

// of returns the loaded bundles of a type.
func (s *Set) of(typ string) []*Bundle {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*Bundle
	for _, b := range s.bundles {
		if b.typ == typ {
			out = append(out, b)
		}
	}
	return out
}

// Loaded tells if a bundle of the type is loaded.
func (s *Set) Loaded(typ string) bool { return len(s.of(typ)) > 0 }

// remove removes a bundle with a changed file from the set, and tells the operator.
// The file stays open, because a different lookup can read it at this time.
func (s *Set) remove(ctx context.Context, b *Bundle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.Index(s.bundles, b)
	if i < 0 {
		return
	}
	s.bundles = slices.Delete(s.bundles, i, i+1)
	slog.ErrorContext(ctx, "intelligence bundle removed", "file", b.name,
		"err", "the file changed after the signature check: restart the server to examine the file again")
}

// Breached tells if the SHA-1 hash of the password as typed, or of its normalized
// form, is in a loaded bundle of the type breached_passwords. It implements
// password.BreachedChecker. A bundle keeps only the first 8 bytes of each hash. Thus
// the check can find a password that is not in the list. The reference document
// gives the rate.
func (s *Set) Breached(ctx context.Context, typed, normalized string) (bool, error) {
	bundles := s.of(TypeBreachedPasswords)
	if len(bundles) == 0 {
		return false, nil
	}
	keys := []uint64{recordOf(typed)}
	if normalized != typed {
		keys = append(keys, recordOf(normalized))
	}
	for _, b := range bundles {
		found, err := b.containsAny(keys)
		// The examination after the lookup also finds a change during the lookup,
		// for example a copy over the file that gives a read error. Then the result
		// is not valid.
		if b.changed() {
			s.remove(ctx, b)
			continue
		}
		if err != nil {
			return false, fmt.Errorf("intelligence bundle: %w", err)
		}
		if found {
			return true, nil
		}
	}
	return false, nil
}

// containsAny tells if the bundle has one of the records.
func (b *Bundle) containsAny(keys []uint64) (bool, error) {
	for _, k := range keys {
		found, err := b.contains(k)
		if err != nil || found {
			return found, err
		}
	}
	return false, nil
}

// Close closes the files of the loaded bundles.
func (s *Set) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for _, b := range s.bundles {
		errs = append(errs, b.Close())
	}
	s.bundles = nil
	return errors.Join(errs...)
}

// LoadDir examines each bundle of the directory dir and adds each valid bundle to
// the set. A file that starts with "." and a file that is not a regular file do not
// load. A bundle that is not valid does not load: the log tells the operator the
// file and the cause. The log contains no hash values. LoadDir returns an error only
// if it cannot read the directory.
func (s *Set) LoadDir(ctx context.Context, dir string, keys []ed25519.PublicKey) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	for _, name := range names {
		if ctx.Err() != nil {
			return nil
		}
		path := filepath.Join(dir, name)
		// os.Stat follows a symbolic link, as in a Kubernetes volume.
		if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		start := time.Now()
		b, err := Open(ctx, path, keys)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			slog.ErrorContext(ctx, "intelligence bundle not loaded", "file", name, "err", err)
			continue
		}
		s.Add(b)
		slog.InfoContext(ctx, "intelligence bundle loaded", "file", name, "type", b.typ, "records", b.count,
			"created", b.created.Format(time.RFC3339), "key_id", b.keyID, "seconds", time.Since(start).Seconds())
	}
	return nil
}
