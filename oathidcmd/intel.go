package oathidcmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/oathid/oathid/internal/intel"
)

// "oathid intel" makes the signing keys and the intelligence bundles (record 0008).
// It operates offline and does not use the configuration of the server.

const intelUsage = `Usage:
  oathid intel keygen --out PREFIX
      Make an Ed25519 key pair: PREFIX.key (the private key, mode 0600) and
      PREFIX.pub (the public key).
  oathid intel build --type breached_passwords --in FILE --key FILE --out FILE
      Make a signed bundle from a Pwned Passwords SHA-1 file (lines HASH:COUNT,
      in ascending order of the hash).
`

func runIntel(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, intelUsage)
		return errors.New("intel: no command")
	}
	switch args[0] {
	case "keygen":
		return runIntelKeygen(args[1:], stdout, stderr)
	case "build":
		return runIntelBuild(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, intelUsage)
		return nil
	default:
		fmt.Fprint(stderr, intelUsage)
		return fmt.Errorf("intel: unknown command %q", args[0])
	}
}

// parseFlags reads the flags of a command. The caller writes the error. Only -h
// writes the usage.
func parseFlags(fs *flag.FlagSet, args []string, stderr io.Writer) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(stderr)
			fs.Usage()
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unknown argument %q", fs.Arg(0))
	}
	return nil
}

// helpIsNoError returns nil for -h: the usage is the result of the command.
func helpIsNoError(err error) error {
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func runIntelKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("intel keygen", flag.ContinueOnError)
	out := fs.String("out", "", "the `PREFIX` of the key files")
	if err := parseFlags(fs, args, stderr); err != nil {
		return helpIsNoError(err)
	}
	if *out == "" {
		return errors.New("intel keygen: --out is required")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	privPEM, pubPEM, err := intel.MarshalKeys(priv)
	if err != nil {
		return err
	}
	privPath, pubPath := *out+".key", *out+".pub"
	// O_EXCL: the command never replaces a key.
	if err := writeNew(privPath, privPEM, 0o600); err != nil {
		return fmt.Errorf("intel keygen: %w", err)
	}
	if err := writeNew(pubPath, pubPEM, 0o644); err != nil {
		_ = os.Remove(privPath)
		return fmt.Errorf("intel keygen: %w", err)
	}
	fmt.Fprintf(stdout, "private key: %s (keep it secret: it signs the bundles)\n", privPath)
	fmt.Fprintf(stdout, "public key:  %s\n", pubPath)
	fmt.Fprintf(stdout, "key ID:      %s\n", intel.KeyID(priv.Public().(ed25519.PublicKey)))
	return nil
}

// writeNew writes a new file with the mode. If the file exists, it returns an error.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func runIntelBuild(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("intel build", flag.ContinueOnError)
	typ := fs.String("type", "", "the `TYPE` of the bundle: breached_passwords")
	in := fs.String("in", "", "the input `FILE`")
	keyFile := fs.String("key", "", "the private key `FILE` of intel keygen")
	out := fs.String("out", "", "the bundle `FILE`")
	if err := parseFlags(fs, args, stderr); err != nil {
		return helpIsNoError(err)
	}
	for _, f := range []struct{ name, v string }{{"type", *typ}, {"in", *in}, {"key", *keyFile}, {"out", *out}} {
		if f.v == "" {
			return fmt.Errorf("intel build: --%s is required", f.name)
		}
	}
	if *typ != intel.TypeBreachedPasswords {
		return fmt.Errorf("intel build: the type %q is not known: use %s", *typ, intel.TypeBreachedPasswords)
	}
	keyData, err := os.ReadFile(*keyFile)
	if err != nil {
		return fmt.Errorf("intel build: %w", err)
	}
	key, err := intel.ParsePrivateKey(keyData)
	if err != nil {
		return fmt.Errorf("intel build: %s: %w", *keyFile, err)
	}
	src, err := os.Open(*in)
	if err != nil {
		return fmt.Errorf("intel build: %w", err)
	}
	defer src.Close()
	start := time.Now()
	res, err := buildToFile(src, *out, key)
	if err != nil {
		return fmt.Errorf("intel build: %s: %w", *in, err)
	}
	fmt.Fprintf(stdout, "bundle:  %s\n", *out)
	fmt.Fprintf(stdout, "type:    %s\n", intel.TypeBreachedPasswords)
	fmt.Fprintf(stdout, "records: %d (from %d hashes)\n", res.Records, res.Lines)
	fmt.Fprintf(stdout, "size:    %d bytes\n", res.Size)
	fmt.Fprintf(stdout, "key ID:  %s\n", res.KeyID)
	fmt.Fprintf(stdout, "time:    %s\n", time.Since(start).Round(time.Second))
	return nil
}

// buildToFile writes the bundle to a temporary file in the directory of out, then
// renames it to out. Thus a server never sees a bundle that is not complete.
func buildToFile(src io.Reader, out string, key ed25519.PrivateKey) (intel.BuildResult, error) {
	tmp, err := os.CreateTemp(filepath.Dir(out), "."+filepath.Base(out)+".tmp-*")
	if err != nil {
		return intel.BuildResult{}, err
	}
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	res, err := intel.BuildBreachedPasswords(src, tmp, key, time.Now())
	if err != nil {
		return res, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return res, err
	}
	if err := tmp.Sync(); err != nil {
		return res, err
	}
	if err := tmp.Close(); err != nil {
		return res, err
	}
	if err := os.Rename(tmp.Name(), out); err != nil {
		return res, err
	}
	done = true
	return res, nil
}
