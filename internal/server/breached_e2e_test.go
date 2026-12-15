package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/intel"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/telemetry"
	"github.com/oathid/oathid/internal/tenant"
)

// intelKey makes an Ed25519 key pair and writes the public key file into dir.
func intelKey(t *testing.T, dir, name string) (ed25519.PrivateKey, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pubPEM, err := intel.MarshalKeys(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name+".pub")
	if err := os.WriteFile(path, pubPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	return priv, path
}

// writePwnedBundle writes a bundle with the SHA-1 hashes of the passwords, from a
// synthetic Pwned Passwords file.
func writePwnedBundle(t *testing.T, path string, key ed25519.PrivateKey, passwords ...string) {
	t.Helper()
	lines := []string{"0000000000000000000000000000000000000001:4", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE:9"}
	for _, p := range passwords {
		d := sha1.Sum([]byte(p))
		lines = append(lines, strings.ToUpper(hex.EncodeToString(d[:]))+":1")
	}
	slices.Sort(lines)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := intel.BuildBreachedPasswords(strings.NewReader(strings.Join(lines, "\r\n")+"\r\n"), f, key, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// TestBreachedPasswordBundle is the acceptance criterion of oathid #34: a
// registration with a password from the list gets error.password_breached.
// The server loads the bundle of OATHID_INTEL_DIR with the key of
// OATHID_INTEL_PUBLIC_KEYS. A bundle with a different key does not load. The read of
// the tenant gives breached_passwords_missing until the list loads.
func TestBreachedPasswordBundle(t *testing.T) {
	// The passwords have no part in common with other values of the test.
	const breached, otherList = "Rv8-Copper-Kestrel-Window-27", "Rv8-Saffron-Harbor-Violet-63"
	keyDir, bundles := t.TempDir(), t.TempDir()
	key, pub := intelKey(t, keyDir, "operator")
	other, _ := intelKey(t, keyDir, "other")
	writePwnedBundle(t, filepath.Join(bundles, "pwned.bundle"), key, breached)
	writePwnedBundle(t, filepath.Join(bundles, "unknown-key.bundle"), other, otherList)

	e := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, IntelDir: bundles, IntelPublicKeys: pub})
	t.Cleanup(func() { _ = e.app.Intel.Close() })
	ctx := context.Background()
	for _, ft := range []string{"sign_in", "registration"} {
		def, err := e.s.Q().GetFlowDefinition(ctx, e.tn.ID, ft)
		if err != nil {
			t.Fatal(err)
		}
		def.Definition.Methods = []string{"passkey", "email_code", "password"}
		def.Definition.RegistrationEnabled = true
		if err := e.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
			t.Fatal(err)
		}
	}
	warnings := func() []string {
		t.Helper()
		var out struct {
			Warnings []string `json:"warnings"`
		}
		if st := e.jsonDo("GET", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID, nil, map[string]string{"Authorization": "Bearer " + devKey}, &out); st != http.StatusOK {
			t.Fatalf("tenant read: %d", st)
		}
		return out.Warnings
	}
	if got := warnings(); !slices.Equal(got, []string{"breached_passwords_missing"}) {
		t.Fatalf("before the load: %v", got)
	}

	buf := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(telemetry.NewLogHandler(buf, slog.LevelDebug)))
	t.Cleanup(func() { slog.SetDefault(old) })
	e.app.LoadIntel(ctx)
	logs := buf.String()
	if !strings.Contains(logs, `"msg":"intelligence bundle loaded","file":"pwned.bundle"`) ||
		!strings.Contains(logs, `"msg":"intelligence bundle not loaded","file":"unknown-key.bundle","err":"no public key has the key ID `+intel.KeyID(other.Public().(ed25519.PublicKey))) {
		t.Fatalf("logs:\n%s", logs)
	}
	if got := warnings(); len(got) != 0 {
		t.Fatalf("after the load: %v", got)
	}

	// The registration.
	var f flowResp
	if st := e.jsonDo("POST", e.pub.URL+"/v1/flows", map[string]any{"type": "registration", "client_id": tenant.DevClientID}, nil, &f); st != http.StatusCreated {
		t.Fatalf("start: %d", st)
	}
	submit := func(step string, values map[string]any) (int, []byte) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"step": step, "values": values})
		resp, body := e.do("POST", e.pub.URL+"/v1/flows/"+f.ID+"/submit", strings.NewReader(string(b)),
			map[string]string{"X-OathID-CSRF": f.CSRFToken, "Content-Type": "application/json"})
		return resp.StatusCode, body
	}
	if st, body := submit("identifier", map[string]any{"identifier": "breached@example.com", "method": "password"}); st != http.StatusOK {
		t.Fatalf("identifier: %d %s", st, body)
	}
	if st, body := submit("code", map[string]any{"code": e.latestCode()}); st != http.StatusOK {
		t.Fatalf("code: %d %s", st, body)
	}
	st, body := submit("password_create", map[string]any{"password": breached})
	if st != http.StatusBadRequest || passwordMessage(t, body) != "error.password_breached" {
		t.Fatalf("breached password: %d %s", st, body)
	}
	// The bundle with the unknown key did not load: its password is not refused.
	st, body = submit("password_create", map[string]any{"password": otherList})
	if st != http.StatusOK {
		t.Fatalf("password of the bundle that did not load: %d %s", st, body)
	}
	for _, p := range []string{breached, otherList} {
		d := sha1.Sum([]byte(p))
		if strings.Contains(strings.ToUpper(logs), strings.ToUpper(hex.EncodeToString(d[:8]))) {
			t.Fatalf("the log has a hash value:\n%s", logs)
		}
	}
}

// passwordMessage returns the key of the first message of the node password.
func passwordMessage(t *testing.T, body []byte) string {
	t.Helper()
	var out struct {
		Step struct {
			Nodes []struct {
				Name     string `json:"name"`
				Messages []struct {
					Key string `json:"key"`
				} `json:"messages"`
			} `json:"nodes"`
		} `json:"step"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	for _, n := range out.Step.Nodes {
		if n.Name == "password" && len(n.Messages) > 0 {
			return n.Messages[0].Key
		}
	}
	return ""
}

// TestIntelConfiguration: an incorrect configuration of the bundles stops the start.
func TestIntelConfiguration(t *testing.T) {
	dir := t.TempDir()
	_, pub := intelKey(t, dir, "k")
	notKey := filepath.Join(dir, "not-a-key.pub")
	if err := os.WriteFile(notKey, []byte("text"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	for name, c := range map[string]struct {
		dir, keys, want string
	}{
		"no keys": {dir, "", "OATHID_INTEL_DIR: set OATHID_INTEL_PUBLIC_KEYS also"},
		"bad key": {dir, notKey, "OATHID_INTEL_PUBLIC_KEYS: " + notKey + ": the file has no PEM block PUBLIC KEY"},
		"no key":  {dir, filepath.Join(dir, "missing.pub"), "OATHID_INTEL_PUBLIC_KEYS:"},
		"no dir":  {filepath.Join(dir, "missing"), pub, "OATHID_INTEL_DIR:"},
		"file":    {pub, pub, "is not a directory"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New(config.Config{Role: config.RoleAll, IntelDir: c.dir, IntelPublicKeys: c.keys}, s, km)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
		})
	}
	if _, err := New(config.Config{Role: config.RoleAll, IntelDir: dir, IntelPublicKeys: pub}, s, km); err != nil {
		t.Fatal(err)
	}
	// A worker process does not use the bundles: the files need not exist.
	missing := filepath.Join(dir, "missing")
	if _, err := New(config.Config{Role: config.RoleWorker, IntelDir: missing, IntelPublicKeys: missing}, s, km); err != nil {
		t.Fatalf("worker: %v", err)
	}
}
