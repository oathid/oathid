package intel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The test passwords. The list contains listed and typedOnly. typedOnly is a
// password with a different NFKC form ("ﬁ" is "fi" in NFKC).
const (
	listed    = "Tq9-listed-password-for-the-test"
	notListed = "Tq9-password-that-is-not-in-the-list"
	typedOnly = "ﬁsh-Tq9-typed-form"
)

func sha1Hex(p string) string {
	d := sha1.Sum([]byte(p))
	return strings.ToUpper(hex.EncodeToString(d[:]))
}

// pwnedFile returns a Pwned Passwords file with the hashes of the passwords and
// some other hashes, in ascending order. The lines end with CRLF, as in the files
// of the official downloader.
func pwnedFile(passwords ...string) string {
	lines := []string{
		"0000000000000000000000000000000000000001:3",
		"7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:12",
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE:1",
	}
	for i, p := range passwords {
		lines = append(lines, sha1Hex(p)+":"+strconv.Itoa(i+1))
	}
	slices.Sort(lines)
	return strings.Join(lines, "\r\n") + "\r\n"
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// build writes a bundle of the input into a new file and returns its path.
func build(t *testing.T, input string, key ed25519.PrivateKey) (string, BuildResult) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "list.bundle")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	res, err := BuildBreachedPasswords(strings.NewReader(input), f, key, time.Unix(1765843200, 0))
	if err != nil {
		t.Fatal(err)
	}
	return path, res
}

func mustOpen(t *testing.T, path string, keys ...ed25519.PublicKey) *Bundle {
	t.Helper()
	b, err := Open(context.Background(), path, keys)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

// TestBuildLoadAndCheck builds a bundle from a small Pwned Passwords file, loads it
// and finds the passwords of the list.
func TestBuildLoadAndCheck(t *testing.T) {
	key := newKey(t)
	path, res := build(t, pwnedFile(listed, typedOnly), key)
	if res.Lines != 5 || res.Records != 5 || res.KeyID != KeyID(pubOf(key)) {
		t.Fatalf("result %+v", res)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Size() != res.Size || res.Size != HeaderSize+5*BreachedRecordSize+SignatureSize {
		t.Fatalf("size %d, result %+v, %v", fi.Size(), res, err)
	}
	b := mustOpen(t, path, pubOf(newKey(t)), pubOf(key))
	if b.Type() != TypeBreachedPasswords || b.Count() != 5 || b.KeyID() != res.KeyID || !b.Created().Equal(time.Unix(1765843200, 0)) {
		t.Fatalf("bundle %+v", b)
	}
	var s Set
	ctx := context.Background()
	if s.Loaded(TypeBreachedPasswords) {
		t.Fatal("an empty set has a bundle")
	}
	if found, err := s.Breached(ctx, listed, listed); found || err != nil {
		t.Fatalf("an empty set: %v %v", found, err)
	}
	s.Add(b)
	if !s.Loaded(TypeBreachedPasswords) || s.Loaded("ip_reputation") {
		t.Fatal("Loaded")
	}
	for _, c := range []struct {
		typed, normalized string
		want              bool
	}{
		{listed, listed, true},
		{notListed, notListed, false},
		// The list has the typed form only: the check finds it.
		{typedOnly, "fish-Tq9-typed-form", true},
		// The list has the normalized form only: the check finds it.
		{"x" + listed, listed, true},
		{"x" + listed, "x" + listed, false},
	} {
		found, err := s.Breached(ctx, c.typed, c.normalized)
		if err != nil || found != c.want {
			t.Errorf("Breached(%q, %q) = %v, %v; want %v", c.typed, c.normalized, found, err, c.want)
		}
	}
}

// TestBuildInput: the build accepts lines without a count and lowercase digits. It
// skips empty lines and duplicates. Two hashes with the same first 8 bytes give one
// record.
func TestBuildInput(t *testing.T) {
	input := "0123456789abcdef0000000000000000000000AA\n" +
		"\n" +
		"0123456789ABCDEF0000000000000000000000BB:2\n" +
		"0123456789ABCDEF0000000000000000000000BB:2\n" +
		"1123456789ABCDEF0000000000000000000000BB:1"
	key := newKey(t)
	path, res := build(t, input, key)
	if res.Lines != 4 || res.Records != 2 {
		t.Fatalf("result %+v", res)
	}
	b := mustOpen(t, path, pubOf(key))
	for _, c := range []struct {
		key  uint64
		want bool
	}{{0x0123456789ABCDEF, true}, {0x1123456789ABCDEF, true}, {0x0123456789ABCDEE, false}, {0, false}, {^uint64(0), false}} {
		if found, err := b.contains(c.key); err != nil || found != c.want {
			t.Errorf("contains(%x) = %v, %v", c.key, found, err)
		}
	}
}

func TestBuildRefusesInput(t *testing.T) {
	key := newKey(t)
	for name, c := range map[string]struct{ input, want string }{
		"not in order": {"8000000000000000000000000000000000000000:1\n7000000000000000000000000000000000000000:1\n", "line 2: the hash is not in ascending order"},
		"NTLM hash":    {"00000000000000000000000000000001:1\n", "line 1: the line does not start with a SHA-1 hash"},
		"not hex":      {"G000000000000000000000000000000000000000:1\n", "line 1: the line does not start with a SHA-1 hash"},
		"count":        {"0000000000000000000000000000000000000001:x\n", "line 1: the count after the colon is not a number"},
		"empty count":  {"0000000000000000000000000000000000000001:\n", "line 1: the count after the colon is empty"},
		"empty":        {"\r\n\n", "the input has no hashes"},
		"long line":    {strings.Repeat("A", readBuffer+10), "line 1 is too long"},
	} {
		t.Run(name, func(t *testing.T) {
			f, err := os.Create(filepath.Join(t.TempDir(), "b"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			_, err = BuildBreachedPasswords(strings.NewReader(c.input), f, key, time.Now())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
		})
	}
}

// TestLookupLargeRange finds records in a range of the index with more records than
// one read: the binary search with reads of one record.
func TestLookupLargeRange(t *testing.T) {
	const n = 5000
	if n <= scanRecords {
		t.Fatal("the range is not larger than one read")
	}
	var sb strings.Builder
	keys := make([]uint64, n)
	for i := range keys {
		// The same first 20 bits for all records: one range of the index.
		keys[i] = 0xABCDE<<44 | uint64(i)*7919
		var h [20]byte
		binary.BigEndian.PutUint64(h[:], keys[i])
		sb.WriteString(strings.ToUpper(hex.EncodeToString(h[:])) + ":1\n")
	}
	key := newKey(t)
	path, res := build(t, sb.String(), key)
	if res.Records != n {
		t.Fatalf("records %d", res.Records)
	}
	b := mustOpen(t, path, pubOf(key))
	for _, i := range []int{0, 1, 511, 512, 2500, 4095, 4096, 4998, n - 1} {
		if found, err := b.contains(keys[i]); !found || err != nil {
			t.Errorf("record %d: %v %v", i, found, err)
		}
		if found, err := b.contains(keys[i] + 1); found || err != nil {
			t.Errorf("record %d + 1: %v %v", i, found, err)
		}
	}
}

// writeBundle writes a bundle with the header h, the data and a signature of key.
func writeBundle(t *testing.T, h header, data []byte, key ed25519.PrivateKey) string {
	t.Helper()
	copy(h.dataHash[:], sha256Sum(data))
	hb := h.encode()
	out := append(append(hb, data...), ed25519.Sign(key, signedDigest(hb))...)
	path := filepath.Join(t.TempDir(), "crafted.bundle")
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func sha256Sum(b []byte) []byte {
	d := sha256.Sum256(b)
	return d[:]
}

// TestOpenRefuses: a bundle with a signature that is not valid, or with a change
// after the signature, does not load.
func TestOpenRefuses(t *testing.T) {
	key, other := newKey(t), newKey(t)
	good, _ := build(t, pwnedFile(listed), key)
	raw, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	// change writes a copy of the good bundle with a change.
	change := func(edit func(b []byte) []byte) string {
		b := edit(slices.Clone(raw))
		p := filepath.Join(t.TempDir(), "changed.bundle")
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	data := slices.Clone(raw[HeaderSize : len(raw)-SignatureSize])
	h, err := decodeHeader(raw[:HeaderSize])
	if err != nil {
		t.Fatal(err)
	}
	notInOrder := slices.Concat(data[8:16], data[:8], data[16:])
	unknown := h
	unknown.typ = "ip_reputation"
	otherID := h
	otherID.keyID = keyID(pubOf(other))

	for name, c := range map[string]struct {
		path string
		keys []ed25519.PublicKey
		want string
	}{
		"other key":         {good, []ed25519.PublicKey{pubOf(other)}, "no public key has the key ID " + KeyID(pubOf(key))},
		"signature changed": {change(func(b []byte) []byte { b[len(b)-1] ^= 1; return b }), []ed25519.PublicKey{pubOf(key)}, ErrSignature.Error()},
		"data changed":      {change(func(b []byte) []byte { b[HeaderSize+3] ^= 1; return b }), []ed25519.PublicKey{pubOf(key)}, ErrSignature.Error()},
		"time changed":      {change(func(b []byte) []byte { b[offCreated+7] ^= 1; return b }), []ed25519.PublicKey{pubOf(key)}, ErrSignature.Error()},
		// The header names the key of the server, but a different key signed it.
		"false key ID": {writeBundle(t, otherID, data, key), []ed25519.PublicKey{pubOf(other)}, ErrSignature.Error()},
		"count changed": {change(func(b []byte) []byte { b[offCount+7]--; return b }), []ed25519.PublicKey{pubOf(key)},
			"the file size does not agree with the number of records"},
		"truncated":    {change(func(b []byte) []byte { return b[:len(b)-1] }), []ed25519.PublicKey{pubOf(key)}, "the file size does not agree"},
		"short":        {change(func(b []byte) []byte { return b[:20] }), []ed25519.PublicKey{pubOf(key)}, "not an intelligence bundle"},
		"magic":        {change(func(b []byte) []byte { b[0] = 'X'; return b }), []ed25519.PublicKey{pubOf(key)}, "not an intelligence bundle"},
		"version":      {change(func(b []byte) []byte { b[offVersion+1] = 2; return b }), []ed25519.PublicKey{pubOf(key)}, "format version 2"},
		"reserved":     {change(func(b []byte) []byte { b[HeaderSize-1] = 1; return b }), []ed25519.PublicKey{pubOf(key)}, "reserved field"},
		"unknown type": {writeBundle(t, unknown, data, key), []ed25519.PublicKey{pubOf(key)}, `the type "ip_reputation" is not known`},
		"not in order": {writeBundle(t, h, notInOrder, key), []ed25519.PublicKey{pubOf(key)}, "not in ascending order"},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := Open(context.Background(), c.path, c.keys)
			if err == nil {
				_ = b.Close()
				t.Fatal("the bundle loads")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
		})
	}
	// The good bundle loads with the correct key.
	mustOpen(t, good, pubOf(key))
}

// TestLoadDir loads the valid bundles of a directory. The log tells the operator
// about each bundle that does not load, and contains no hash values.
func TestLoadDir(t *testing.T) {
	key, other := newKey(t), newKey(t)
	dir := t.TempDir()
	good, _ := build(t, pwnedFile(listed), key)
	bad, _ := build(t, pwnedFile(notListed), other)
	for name, src := range map[string]string{"a-good.bundle": good, "b-bad.bundle": bad, ".hidden.bundle": bad} {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not a bundle"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	var s Set
	t.Cleanup(func() { _ = s.Close() })
	if err := s.LoadDir(context.Background(), dir, []ed25519.PublicKey{pubOf(key)}); err != nil {
		t.Fatal(err)
	}
	if bundles := s.of(TypeBreachedPasswords); len(bundles) != 1 {
		t.Fatalf("loaded %d bundles", len(bundles))
	}
	ctx := context.Background()
	if found, _ := s.Breached(ctx, listed, listed); !found {
		t.Fatal("the good bundle is not loaded")
	}
	if found, _ := s.Breached(ctx, notListed, notListed); found {
		t.Fatal("the bundle with the other key is loaded")
	}
	out := logs.String()
	for _, want := range []string{
		`msg="intelligence bundle loaded" file=a-good.bundle type=breached_passwords records=4`,
		`msg="intelligence bundle not loaded" file=b-bad.bundle err="no public key has the key ID ` + KeyID(pubOf(other)) + `"`,
		`msg="intelligence bundle not loaded" file=notes.txt err="the file is not an intelligence bundle"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the log has no %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, ".hidden") || strings.Contains(out, "sub") {
		t.Errorf("the log has a hidden file or a directory:\n%s", out)
	}
	for _, p := range []string{listed, notListed} {
		h := sha1Hex(p)
		if strings.Contains(strings.ToUpper(out), h[:16]) {
			t.Errorf("the log has a hash value:\n%s", out)
		}
	}
	if err := s.LoadDir(ctx, filepath.Join(dir, "missing"), nil); err == nil {
		t.Fatal("a missing directory gives no error")
	}
}

func TestKeys(t *testing.T) {
	key := newKey(t)
	privPEM, pubPEM, err := MarshalKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePrivateKey(privPEM)
	if err != nil || !got.Equal(key) {
		t.Fatalf("private key %v", err)
	}
	if _, err := ParsePrivateKey(pubPEM); err == nil {
		t.Fatal("a public key is a private key")
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	other := newKey(t)
	_, otherPEM, _ := MarshalKeys(other)
	a := write("a.pub", pubPEM)
	both := write("both.pub", append(slices.Clone(pubPEM), otherPEM...))
	keys, err := ReadPublicKeys(a + " , " + both)
	if err != nil || len(keys) != 3 || !keys[0].Equal(pubOf(key)) || !keys[2].Equal(pubOf(other)) {
		t.Fatalf("keys %d %v", len(keys), err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	for name, data := range map[string][]byte{
		"private.pem": privPEM,
		"rsa.pub":     pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaDER}),
		"empty.pub":   nil,
	} {
		if _, err := ReadPublicKeys(write(name, data)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := ReadPublicKeys(filepath.Join(dir, "missing.pub")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	if _, err := ReadPublicKeys(" , "); err == nil {
		t.Error("an empty list gives no error")
	}
}

// TestChangedFile: a copy over a loaded bundle removes the bundle from the set. The
// index does not agree with the new data, and the new data has no examined
// signature.
func TestChangedFile(t *testing.T) {
	key := newKey(t)
	path, _ := build(t, pwnedFile(listed), key)
	other, _ := build(t, pwnedFile(listed, notListed), key)
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	for name, edit := range map[string]func(){
		"copy": func() {
			data, err := os.ReadFile(other)
			if err != nil {
				t.Fatal(err)
			}
			// os.WriteFile writes into the same file, as cp does.
			if err := os.WriteFile(path, data, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"time": func() {
			if err := os.Chtimes(path, time.Now(), time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			logs.Reset()
			var s Set
			s.Add(mustOpen(t, path, pubOf(key)))
			ctx := context.Background()
			if found, err := s.Breached(ctx, listed, listed); !found || err != nil {
				t.Fatalf("before: %v %v", found, err)
			}
			edit()
			if found, err := s.Breached(ctx, listed, listed); found || err != nil {
				t.Fatalf("after: %v %v", found, err)
			}
			if s.Loaded(TypeBreachedPasswords) {
				t.Fatal("the changed bundle stays loaded")
			}
			if !strings.Contains(logs.String(), `msg="intelligence bundle removed" file=list.bundle`) {
				t.Fatalf("log: %s", logs.String())
			}
		})
	}
}

// truncateOnRead cuts the file before the first read: a copy over the file after the
// start of a lookup.
type truncateOnRead struct {
	t    *testing.T
	f    *os.File
	path string
	done bool
}

func (r *truncateOnRead) ReadAt(p []byte, off int64) (int, error) {
	if !r.done {
		r.done = true
		if err := os.Truncate(r.path, HeaderSize); err != nil {
			r.t.Fatal(err)
		}
	}
	return r.f.ReadAt(p, off)
}

// TestChangedDuringLookup: a change of the file during a lookup gives a read error.
// The check removes the bundle, as for a change before the lookup, and does not
// give an error.
func TestChangedDuringLookup(t *testing.T) {
	key := newKey(t)
	path, _ := build(t, pwnedFile(listed), key)
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	b := mustOpen(t, path, pubOf(key))
	b.r = &truncateOnRead{t: t, f: b.f, path: path}
	var s Set
	s.Add(b)
	if found, err := s.Breached(context.Background(), listed, listed); found || err != nil {
		t.Fatalf("Breached: %v %v", found, err)
	}
	if s.Loaded(TypeBreachedPasswords) {
		t.Fatal("the changed bundle stays loaded")
	}
	if !strings.Contains(logs.String(), `msg="intelligence bundle removed" file=list.bundle`) {
		t.Fatalf("log: %s", logs.String())
	}
}
