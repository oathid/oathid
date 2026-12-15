package oathidcmd

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/intel"
)

// TestIntelKeygenAndBuild makes a key pair and a bundle with the commands. Then the
// server code loads the bundle with the public key file, and finds the password of
// the list.
func TestIntelKeygenAndBuild(t *testing.T) {
	dir := t.TempDir()
	prefix := filepath.Join(dir, "signing")
	var out, errOut bytes.Buffer
	if err := run(BuildInfo{Version: "dev"}, []string{"intel", "keygen", "--out", prefix}, &out, &errOut); err != nil {
		t.Fatalf("keygen: %v %s", err, errOut.String())
	}
	fi, err := os.Stat(prefix + ".key")
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("the private key has the mode %o", fi.Mode().Perm())
	}
	keys, err := intel.ReadPublicKeys(prefix + ".pub")
	if err != nil || len(keys) != 1 {
		t.Fatalf("public key: %v", err)
	}
	if !strings.Contains(out.String(), "key ID:      "+intel.KeyID(keys[0])) {
		t.Fatalf("keygen output %q", out.String())
	}
	// The command never replaces a key.
	before, _ := os.ReadFile(prefix + ".key")
	if err := run(BuildInfo{Version: "dev"}, []string{"intel", "keygen", "--out", prefix}, &out, &errOut); err == nil {
		t.Fatal("keygen replaces a key")
	}
	if after, _ := os.ReadFile(prefix + ".key"); !bytes.Equal(before, after) {
		t.Fatal("the private key changed")
	}

	const password = "Tq9-cli-test-password-in-the-list"
	d := sha1.Sum([]byte(password))
	lines := []string{
		"00000000DD7F4E5B1B6C9A3B9A9D5E8C7B6A5F41:7",
		strings.ToUpper(hex.EncodeToString(d[:])) + ":1",
		"FFFFFFFF0D7F4E5B1B6C9A3B9A9D5E8C7B6A5F41:2",
	}
	slices.Sort(lines)
	in := filepath.Join(dir, "pwned.txt")
	if err := os.WriteFile(in, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "breached.bundle")
	out.Reset()
	err = run(BuildInfo{Version: "dev"}, []string{"intel", "build", "--type", "breached_passwords", "--in", in,
		"--key", prefix + ".key", "--out", bundle}, &out, &errOut)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if !strings.Contains(out.String(), "records: 3 (from 3 hashes)") {
		t.Fatalf("build output %q", out.String())
	}
	// No temporary file stays.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temporary file %s", e.Name())
		}
	}
	b, err := intel.Open(context.Background(), bundle, keys)
	if err != nil {
		t.Fatal(err)
	}
	var s intel.Set
	s.Add(b)
	defer s.Close()
	if found, err := s.Breached(context.Background(), password, password); !found || err != nil {
		t.Fatalf("Breached: %v %v", found, err)
	}
}

func TestIntelBuildErrors(t *testing.T) {
	dir := t.TempDir()
	prefix := filepath.Join(dir, "k")
	var out, errOut bytes.Buffer
	if err := run(BuildInfo{}, []string{"intel", "keygen", "--out", prefix}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	unsorted := filepath.Join(dir, "unsorted.txt")
	if err := os.WriteFile(unsorted, []byte("8000000000000000000000000000000000000000:1\n7000000000000000000000000000000000000000:1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "out.bundle")
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no command":   {[]string{"intel"}, "intel: no command"},
		"unknown":      {[]string{"intel", "sign"}, `unknown command "sign"`},
		"keygen --out": {[]string{"intel", "keygen"}, "--out is required"},
		"no type":      {[]string{"intel", "build", "--in", unsorted, "--key", prefix + ".key", "--out", bundle}, "--type is required"},
		"type":         {[]string{"intel", "build", "--type", "ip_reputation", "--in", unsorted, "--key", prefix + ".key", "--out", bundle}, `the type "ip_reputation" is not known`},
		"public key":   {[]string{"intel", "build", "--type", "breached_passwords", "--in", unsorted, "--key", prefix + ".pub", "--out", bundle}, "no PEM block PRIVATE KEY"},
		"not sorted":   {[]string{"intel", "build", "--type", "breached_passwords", "--in", unsorted, "--key", prefix + ".key", "--out", bundle}, "line 2: the hash is not in ascending order"},
		"argument":     {[]string{"intel", "keygen", "--out", prefix + "2", "extra"}, `unknown argument "extra"`},
	} {
		t.Run(name, func(t *testing.T) {
			err := run(BuildInfo{}, c.args, &out, &errOut)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
		})
	}
	// A failed build writes no bundle and no temporary file.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() == "out.bundle" || strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("file %s", e.Name())
		}
	}
}

// -h writes the usage of the command and is not an error.
func TestIntelHelp(t *testing.T) {
	for _, cmd := range []string{"keygen", "build"} {
		var out, errOut bytes.Buffer
		if err := run(BuildInfo{}, []string{"intel", cmd, "-h"}, &out, &errOut); err != nil {
			t.Fatalf("%s -h: %v", cmd, err)
		}
		if !strings.Contains(errOut.String(), "-out") {
			t.Fatalf("%s -h: usage %q", cmd, errOut.String())
		}
	}
}
