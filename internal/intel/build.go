package intel

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"
)

// BuildResult tells the result of a build.
type BuildResult struct {
	// Lines is the number of hash lines of the input.
	Lines uint64
	// Records is the number of records of the bundle. Two hashes with the same first
	// 8 bytes give one record.
	Records uint64
	// KeyID is the key ID of the signing key.
	KeyID string
	// Size is the size of the bundle in bytes.
	Size int64
}

// The buffer sizes of a build.
const (
	readBuffer  = 1 << 20
	writeBuffer = 1 << 20
	// chunkRecords is the number of records that the build hashes and writes in
	// one step.
	chunkRecords = 8192
)

// BundleWriter is the destination of a build: a file. The build writes the data
// in sequence, then it writes the header at the start.
type BundleWriter interface {
	io.Writer
	io.WriterAt
}

// BuildBreachedPasswords reads a Pwned Passwords file from in and writes a signed
// bundle of the type breached_passwords to out. Each line of the input has a SHA-1
// hash in 40 hexadecimal digits, then a colon and a count. The count is optional.
// The lines must be in ascending order of the hash, as the official downloader
// gives them. The build reads the input as a stream. It keeps only one buffer of
// the input and one buffer of the output in memory. out must be empty.
func BuildBreachedPasswords(in io.Reader, out BundleWriter, key ed25519.PrivateKey, created time.Time) (BuildResult, error) {
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return BuildResult{}, errors.New("the signing key is not an Ed25519 private key")
	}
	h := header{recordSize: BreachedRecordSize, typ: TypeBreachedPasswords, created: created, keyID: keyID(pub)}
	res := BuildResult{KeyID: KeyID(pub)}
	w := bufio.NewWriterSize(out, writeBuffer)
	// The header is not known before the end. The build writes zero bytes in its
	// place, then the header at the end.
	if _, err := w.Write(make([]byte, HeaderSize)); err != nil {
		return res, err
	}
	data := sha256.New()
	chunk := make([]byte, 0, chunkRecords*BreachedRecordSize)
	flush := func() error {
		data.Write(chunk)
		_, err := w.Write(chunk)
		chunk = chunk[:0]
		return err
	}
	r := bufio.NewReaderSize(in, readBuffer)
	var prev, cur [20]byte
	var prevKey uint64
	var line uint64
	for {
		raw, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return res, fmt.Errorf("line %d is too long", line+1)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return res, err
		}
		if len(raw) > 0 {
			line++
			text := bytes.TrimRight(raw, "\r\n")
			if len(text) > 0 {
				if perr := parseHashLine(text, &cur); perr != nil {
					return res, fmt.Errorf("line %d: %w", line, perr)
				}
				res.Lines++
				if res.Lines > 1 {
					c := bytes.Compare(cur[:], prev[:])
					if c < 0 {
						return res, fmt.Errorf("line %d: the hash is not in ascending order: sort the file", line)
					}
					if c == 0 {
						continue
					}
				}
				prev = cur
				k := binary.BigEndian.Uint64(cur[:BreachedRecordSize])
				if res.Records == 0 || k != prevKey {
					chunk = binary.BigEndian.AppendUint64(chunk, k)
					res.Records++
					prevKey = k
					if len(chunk) == cap(chunk) {
						if err := flush(); err != nil {
							return res, err
						}
					}
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	if res.Records == 0 {
		return res, errors.New("the input has no hashes")
	}
	if err := flush(); err != nil {
		return res, err
	}
	h.count = res.Records
	copy(h.dataHash[:], data.Sum(nil))
	hb := h.encode()
	if _, err := w.Write(ed25519.Sign(key, signedDigest(hb))); err != nil {
		return res, err
	}
	if err := w.Flush(); err != nil {
		return res, err
	}
	if _, err := out.WriteAt(hb, 0); err != nil {
		return res, err
	}
	res.Size = HeaderSize + int64(res.Records)*BreachedRecordSize + SignatureSize
	return res, nil
}

// parseHashLine reads a line "HEX40" or "HEX40:count" into h.
func parseHashLine(text []byte, h *[20]byte) error {
	hexPart, count, hasCount := bytes.Cut(text, []byte{':'})
	if len(hexPart) != 40 {
		return errors.New("the line does not start with a SHA-1 hash in 40 hexadecimal digits")
	}
	if _, err := hex.Decode(h[:], hexPart); err != nil {
		return errors.New("the line does not start with a SHA-1 hash in 40 hexadecimal digits")
	}
	if hasCount {
		if len(count) == 0 {
			return errors.New("the count after the colon is empty")
		}
		for _, c := range count {
			if c < '0' || c > '9' {
				return errors.New("the count after the colon is not a number")
			}
		}
	}
	return nil
}
