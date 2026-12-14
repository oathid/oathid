package server

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"

	"github.com/oathid/oathid/internal/importer"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// importUser is one line of the import file of TestIdentityImportSignIn.
type importUser struct {
	email, password, hash string
}

// importUsers returns a user with a hash of each format of the import. The hashes
// are of other systems: OathID never makes them.
func importUsers(t *testing.T) []importUser {
	t.Helper()
	b64 := base64.RawStdEncoding
	salt := []byte("0123456789abcdef")
	bc := func(pw, version string) string {
		h, err := bcrypt.GenerateFromPassword([]byte(pw), 4)
		if err != nil {
			t.Fatal(err)
		}
		return "$" + version + string(h[3:])
	}
	pb := func(pw string, phc bool) string {
		k, err := pbkdf2.Key(sha256.New, pw, salt, 2000, 32)
		if err != nil {
			t.Fatal(err)
		}
		if phc {
			return "$pbkdf2-sha256$i=2000,l=32$" + b64.EncodeToString(salt) + "$" + b64.EncodeToString(k)
		}
		ab64 := func(b []byte) string { return strings.ReplaceAll(b64.EncodeToString(b), "+", ".") }
		return "$pbkdf2-sha256$2000$" + ab64(salt) + "$" + ab64(k)
	}
	sc := func(pw string) string {
		k, err := scrypt.Key([]byte(pw), salt, 1<<10, 8, 1, 32)
		if err != nil {
			t.Fatal(err)
		}
		return "$scrypt$ln=10,r=8,p=1$" + b64.EncodeToString(salt) + "$" + b64.EncodeToString(k)
	}
	ar := func(pw string) string {
		k := argon2.IDKey([]byte(pw), salt, 1, 8192, 2, 32)
		return "$argon2id$v=19$m=8192,t=1,p=2$" + b64.EncodeToString(salt) + "$" + b64.EncodeToString(k)
	}
	users := []importUser{
		{email: "argon@example.com", password: "Argon-Lantern-Orchid-11"},
		{email: "pbkdf2@example.com", password: "Pbkdf-Lantern-Orchid-22"},
		{email: "pbkdf2-phc@example.com", password: "PbkdfPhc-Lantern-Orchid-33"},
		{email: "scrypt@example.com", password: "Scrypt-Lantern-Orchid-44"},
		{email: "bcrypt-2a@example.com", password: "Bcrypt2a-Lantern-Orchid-55"},
		{email: "bcrypt-2b@example.com", password: "Bcrypt2b-Lantern-Orchid-66"},
		{email: "bcrypt-2y@example.com", password: "Bcrypt2y-Lantern-Orchid-77"},
		// The earlier system hashed the typed form, with the ligature "ﬁ" (U+FB01).
		{email: "typed@example.com", password: "ﬁne-Lantern-Orchid-88-ﬁ"},
	}
	users[0].hash = ar(users[0].password)
	users[1].hash = pb(users[1].password, false)
	users[2].hash = pb(users[2].password, true)
	users[3].hash = sc(users[3].password)
	users[4].hash = bc(users[4].password, "2a")
	users[5].hash = bc(users[5].password, "2b")
	users[6].hash = bc(users[6].password, "2y")
	users[7].hash = bc(users[7].password, "2b")
	if password.Normalize(users[7].password) == users[7].password {
		t.Fatal("the typed password has one form")
	}
	return users
}

// TestIdentityImportSignIn imports a file with a password hash of each format through
// the Admin API. The worker runs the job. Each identity signs in with its password
// through the flow, and after the sign-in its hash is an Argon2id hash with the
// present parameters. A second run of the file makes no duplicate identities. No log
// line, no audit event and no job contains a value of the file.
func TestIdentityImportSignIn(t *testing.T) {
	e := newE2E(t)
	// The logs without the redaction: the test must find each value that the code
	// writes.
	buf := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	ctx := context.Background()
	def, err := e.s.Q().GetFlowDefinition(ctx, e.tn.ID, "sign_in")
	if err != nil {
		t.Fatal(err)
	}
	def.Definition.Methods = []string{"passkey", "email_code", "password"}
	if err := e.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}
	// The test signs in many identities from one source: without these thresholds
	// the risk engine delays the submits.
	pol, err := e.s.Q().GetRiskPolicy(ctx, e.tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	pol.Policy.IPVelocity = store.VelocityRule{WindowSeconds: 300, DelayThreshold: 500, BlockThreshold: 1000}
	pol.Policy.IPIdentifiers = store.VelocityRule{WindowSeconds: 600, DelayThreshold: 500, BlockThreshold: 1000}
	if err := e.s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
		t.Fatal(err)
	}

	users := importUsers(t)
	var file bytes.Buffer
	for _, u := range users {
		line, _ := json.Marshal(map[string]any{
			"traits":      map[string]any{"email": u.email},
			"identifiers": []map[string]any{{"type": "email", "value": u.email, "verified": true}},
			"credentials": []map[string]any{{"type": "password", "hash": u.hash}},
		})
		file.Write(line)
		file.WriteString("\n")
	}
	adm := map[string]string{"Authorization": "Bearer " + devKey, "Content-Type": "application/x-ndjson"}
	worker := importer.NewWorker(e.s, 0)
	runImport := func() map[string]any {
		t.Helper()
		resp, body := e.do("POST", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/identity-imports", bytes.NewReader(file.Bytes()), adm)
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("start: %d %s", resp.StatusCode, body)
		}
		var job map[string]any
		_ = json.Unmarshal(body, &job)
		for {
			n, err := worker.RunOnce(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				break
			}
		}
		resp, body = e.do("GET", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/identity-imports/"+job["id"].(string), nil, adm)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("read: %d %s", resp.StatusCode, body)
		}
		job = nil
		_ = json.Unmarshal(body, &job)
		return job
	}
	job := runImport()
	if job["state"] != "completed" || job["total"] != float64(len(users)) || job["passed"] != float64(len(users)) ||
		job["failed"] != float64(0) || job["skipped"] != float64(0) {
		t.Fatalf("first job %v", job)
	}

	hashOf := func(t *testing.T, email string) string {
		t.Helper()
		idf, err := e.s.Q().FindIdentifier(ctx, e.tn.ID, "email", email)
		if err != nil {
			t.Fatal(err)
		}
		creds, err := e.s.Q().ListCredentials(ctx, e.tn.ID, idf.IdentityID)
		if err != nil || len(creds) != 1 {
			t.Fatalf("credentials of %s: %d %v", email, len(creds), err)
		}
		var pd store.PasswordData
		if err := json.Unmarshal(creds[0].Data, &pd); err != nil {
			t.Fatal(err)
		}
		return pd.Hash
	}
	signIn := func(t *testing.T, email, pw string, want int) flowResp {
		t.Helper()
		e.newBrowser()
		var f flowResp
		if st := e.jsonDo("POST", e.pub.URL+"/v1/flows", map[string]any{"type": "sign_in", "client_id": tenant.DevClientID}, nil, &f); st != http.StatusCreated {
			t.Fatalf("start: %d", st)
		}
		hdr := map[string]string{"X-OathID-CSRF": f.CSRFToken}
		u := e.pub.URL + "/v1/flows/" + f.ID + "/submit"
		var g flowResp
		if st := e.jsonDo("POST", u, map[string]any{"step": "identifier", "values": map[string]any{"identifier": email, "method": "password"}}, hdr, &g); st != http.StatusOK || g.Step == nil || g.Step.Name != "password" {
			t.Fatalf("%s: identifier: %d %+v", email, st, g)
		}
		g = flowResp{}
		if st := e.jsonDo("POST", u, map[string]any{"step": "password", "values": map[string]any{"password": pw}}, hdr, &g); st != want {
			t.Fatalf("%s: password: %d, want %d: %+v", email, st, want, g)
		}
		return g
	}

	// An incorrect password does not change the hash. Only one user gets an incorrect
	// password: the risk engine blocks incorrect passwords for many identities from
	// one source (password_spraying).
	signIn(t, users[0].email, users[0].password+"x", http.StatusBadRequest)
	if hashOf(t, users[0].email) != users[0].hash {
		t.Fatal("an incorrect password changed the hash")
	}
	for _, u := range users {
		t.Run(u.email, func(t *testing.T) {
			if got := hashOf(t, u.email); got != u.hash || !password.NeedsRehash(got) {
				t.Fatalf("the imported hash %q is not the hash of the file", got)
			}
			if f := signIn(t, u.email, u.password, http.StatusOK); f.State != "completed" {
				t.Fatalf("sign-in: %+v", f)
			}
			h := hashOf(t, u.email)
			if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") || password.NeedsRehash(h) {
				t.Fatalf("the hash after the sign-in is %q", h)
			}
			// The new hash is the hash of the NFKC form. The typed form and the NFKC
			// form sign in.
			for _, pw := range []string{u.password, password.Normalize(u.password)} {
				if f := signIn(t, u.email, pw, http.StatusOK); f.State != "completed" {
					t.Fatalf("sign-in after the rehash: %+v", f)
				}
			}
		})
	}

	// The second run of the same file skips each line.
	job = runImport()
	if job["state"] != "completed" || job["passed"] != float64(0) || job["skipped"] != float64(len(users)) ||
		job["failed"] != float64(0) {
		t.Fatalf("second job %v", job)
	}
	var n int
	if err := e.s.Pool().QueryRow(ctx, `SELECT count(*) FROM identities WHERE tenant_id = $1`, e.tn.ID).Scan(&n); err != nil || n != len(users) {
		t.Fatalf("%d identities, want %d: %v", n, len(users), err)
	}

	// No value of the file in the logs, the audit events, the jobs and the outbox.
	sources := map[string]string{"logs": buf.String()}
	for _, table := range []string{"audit_events", "identity_imports", "outbox"} {
		var text string
		if err := e.s.Pool().QueryRow(ctx, `SELECT coalesce(string_agg(t::text, ' '), '') FROM `+table+` t`).Scan(&text); err != nil {
			t.Fatal(err)
		}
		sources[table] = text
	}
	if !strings.Contains(sources["logs"], "identity import completed") || !strings.Contains(sources["audit_events"], importer.ActionCompleted) {
		t.Fatal("the test did not get the logs or the audit events")
	}
	for name, text := range sources {
		for _, u := range users {
			for _, v := range []string{u.email, u.password, u.hash, u.hash[len(u.hash)-20:]} {
				if strings.Contains(text, v) {
					t.Errorf("%s contains a value of the file of %s", name, u.email)
				}
			}
		}
		if strings.Contains(text, "$argon2id$") || strings.Contains(text, "$2b$") {
			t.Errorf("%s contains a password hash", name)
		}
	}
	if t.Failed() {
		fmt.Println(sources["logs"])
	}
}
