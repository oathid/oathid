package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/connectors/ldaptest"
	"github.com/oathid/oathid/internal/importer"
	"github.com/oathid/oathid/internal/modaccess"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/telemetry"
	"github.com/oathid/oathid/internal/tenant"
)

// The people of the directory of the end-to-end tests. The passwords have no part in
// common with other values of the tests.
const (
	dirAda     = "ada.lovelace@example.org"
	dirAdaPW   = "Ld7-Harbor-Violet-Quill-29"
	dirWrongPW = "Ld7-Harbor-Violet-Quill-92"
	dirGrace   = "grace.hopper@example.org"
	dirLinus   = "linus.ito@example.org"
	dirSvcPW   = "Ld7-Service-Meadow-Lark-71"
)

// dirPerson is one account of the directory.
type dirPerson struct {
	uid, mail, name, password string
}

// dirPeople are the accounts of the scenario. The account without a mail and the
// account with an incorrect mail give line errors.
var dirPeople = []dirPerson{
	{uid: "ada", mail: dirAda, name: "Ada Lovelace", password: dirAdaPW},
	{uid: "grace", mail: dirGrace, name: "Grace Hopper", password: "Ld7-Grace-Pw-Unused-01"},
	{uid: "linus", mail: dirLinus, name: "Linus Ito"},
	{uid: "nomail", name: "No Mail"},
	{uid: "badmail", mail: "not-an-address", name: "Bad Mail"},
}

// dirTarget is a directory server of the scenario.
type dirTarget struct {
	url, caPEM, baseDN, bindDN, bindPW string
}

// adminPatch changes the dev tenant through the Admin API with a merge patch.
func (e *e2e) adminPatch(patch string) (int, []byte) {
	e.t.Helper()
	adm := map[string]string{"Authorization": "Bearer " + devKey}
	resp, body := e.do("GET", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID, nil, adm)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("read the tenant: %d %s", resp.StatusCode, body)
	}
	adm["If-Match"] = resp.Header.Get("ETag")
	adm["Content-Type"] = "application/merge-patch+json"
	resp, body = e.do("PATCH", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID, strings.NewReader(patch), adm)
	return resp.StatusCode, body
}

// useDirectory puts the password of the service account as a tenant secret, and
// selects directory.ldap for the target.
func (e *e2e) useDirectory(d dirTarget) {
	e.t.Helper()
	adm := map[string]string{"Authorization": "Bearer " + devKey, "Content-Type": "application/json"}
	resp, body := e.do("PUT", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/secrets/directory-password",
		strings.NewReader(`{"value":"`+d.bindPW+`"}`), adm)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("put the secret: %d %s", resp.StatusCode, body)
	}
	cfg := map[string]any{
		"url": d.url, "base_dn": d.baseDN, "bind_dn": d.bindDN, "bind_password": "directory-password",
		"user_filter": "(objectClass=inetOrgPerson)", "login_attribute": "mail",
		"mapping": map[string]string{"email": "mail", "name": "cn"}, "ca_pem": d.caPEM, "timeout_ms": 5000,
	}
	if strings.HasPrefix(d.url, "ldap://") {
		cfg["start_tls"] = true
	}
	patch, _ := json.Marshal(map[string]any{"settings": map[string]any{
		"modules":       map[string]string{"directory": "directory.ldap"},
		"module_config": map[string]any{"directory": cfg},
	}})
	if st, body := e.adminPatch(string(patch)); st != http.StatusOK {
		e.t.Fatalf("select the directory: %d %s", st, body)
	}
}

// startDirectoryImport sends the import with the source directory.
func (e *e2e) startDirectoryImport() (int, map[string]any) {
	e.t.Helper()
	var out map[string]any
	st := e.jsonDo("POST", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/identity-imports", map[string]any{"source": "directory"},
		map[string]string{"Authorization": "Bearer " + devKey}, &out)
	return st, out
}

// runDirectoryImport sends the import, runs the worker until the job ends, and
// returns the job.
func (e *e2e) runDirectoryImport() map[string]any {
	e.t.Helper()
	st, job := e.startDirectoryImport()
	if st != http.StatusAccepted || job["state"] != "queued" {
		e.t.Fatalf("start the import: %d %v", st, job)
	}
	worker := importer.NewWorker(e.s, 0)
	ctx := context.Background()
	for {
		n, err := worker.RunOnce(ctx)
		if err != nil {
			e.t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	var out map[string]any
	if st := e.jsonDo("GET", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/identity-imports/"+job["id"].(string), nil,
		map[string]string{"Authorization": "Bearer " + devKey}, &out); st != http.StatusOK {
		e.t.Fatalf("read the import: %d", st)
	}
	return out
}

// directoryScenario is acceptance criterion 1 with the directory target d: a
// password check through the migrate_credential hook with the module directory, then
// an import of the accounts through the Admin API. The logs, the audit events, the
// flows and the jobs do not contain a password, and the logs do not contain an
// address of a person.
func directoryScenario(t *testing.T, e *e2e, d dirTarget) {
	buf := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(telemetry.NewLogHandler(buf, slog.LevelDebug)))
	t.Cleanup(func() { slog.SetDefault(old) })
	ctx := context.Background()
	def, err := e.s.Q().GetFlowDefinition(ctx, e.tn.ID, "sign_in")
	if err != nil {
		t.Fatal(err)
	}
	def.Definition.Methods = []string{"passkey", "email_code", "password"}
	def.Definition.RegistrationEnabled = true
	if err := e.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}
	e.useDirectory(d)
	st, body := e.adminPatch(`{"settings":{"hooks":{"migrate_credential":{"module":"directory","timeout_ms":5000,"failure_policy":"fail_closed"}}}}`)
	if st != http.StatusOK || !strings.Contains(string(body), `"migrate_credential":{"module":"directory","timeout_ms":5000,"failure_policy":"fail_closed"}`) {
		t.Fatalf("set the hook: %d %s", st, body)
	}

	type run struct{ flowID, csrf string }
	start := func(identifier string) run {
		t.Helper()
		e.newBrowser()
		var f flowResp
		if st := e.jsonDo("POST", e.pub.URL+"/v1/flows", map[string]any{"type": "sign_in", "client_id": tenant.DevClientID}, nil, &f); st != http.StatusCreated {
			t.Fatalf("start: %d", st)
		}
		r := run{flowID: f.ID, csrf: f.CSRFToken}
		f = flowResp{}
		st := e.jsonDo("POST", e.pub.URL+"/v1/flows/"+r.flowID+"/submit", map[string]any{"step": "identifier",
			"values": map[string]any{"identifier": identifier, "method": "password"}}, map[string]string{"X-OathID-CSRF": r.csrf}, &f)
		if st != http.StatusOK || f.Step == nil || f.Step.Name != "password" {
			t.Fatalf("identifier %s: %d %+v", identifier, st, f)
		}
		return r
	}
	submit := func(r run, pw string, want int) map[string]any {
		t.Helper()
		var out map[string]any
		st := e.jsonDo("POST", e.pub.URL+"/v1/flows/"+r.flowID+"/submit", map[string]any{"step": "password",
			"values": map[string]any{"password": pw}}, map[string]string{"X-OathID-CSRF": r.csrf}, &out)
		if st != want {
			t.Fatalf("password: status %d, want %d: %v", st, want, out)
		}
		return out
	}
	stepOf := func(out map[string]any) (string, string) {
		st, _ := out["step"].(map[string]any)
		key := ""
		if msgs, _ := st["messages"].([]any); len(msgs) == 1 {
			key, _ = msgs[0].(map[string]any)["key"].(string)
		}
		name, _ := st["name"].(string)
		return name, key
	}

	// An incorrect password, then the correct password: the bind makes the identity.
	r := start(dirAda)
	if _, k := stepOf(submit(r, dirWrongPW, http.StatusBadRequest)); k != "error.password_invalid" {
		t.Fatalf("incorrect password: %s", k)
	}
	if out := submit(r, dirAdaPW, http.StatusOK); out["state"] != "completed" {
		t.Fatalf("sign-in: %v", out)
	}
	idf, err := e.s.Q().FindSignInIdentifier(ctx, e.tn.ID, "email", dirAda)
	if err != nil || idf.Verified || idf.Source != store.IdentifierSourceImport {
		t.Fatalf("identifier %+v %v", idf, err)
	}
	ident, err := e.s.Q().GetIdentity(ctx, e.tn.ID, idf.IdentityID)
	if err != nil || !strings.Contains(string(ident.Traits), `"name": "Ada Lovelace"`) && !strings.Contains(string(ident.Traits), `"name":"Ada Lovelace"`) {
		t.Fatalf("traits %s %v", ident.Traits, err)
	}
	creds, err := e.s.Q().ListCredentials(ctx, e.tn.ID, idf.IdentityID)
	if err != nil || len(creds) != 1 || creds[0].Type != store.CredentialPassword {
		t.Fatalf("credentials %+v %v", creds, err)
	}
	// The next sign-in uses the hash of OathID.
	if out := submit(start(dirAda), dirAdaPW, http.StatusOK); out["state"] != "completed" {
		t.Fatalf("second sign-in: %v", out)
	}
	// An identifier that the directory does not have: the form combined continues as
	// a registration.
	if name, _ := stepOf(submit(start("nobody.here@example.org"), dirAdaPW, http.StatusOK)); name != "code" {
		t.Fatalf("unknown identifier: step %s", name)
	}

	// The import: one line for each account of the filter. ada exists, thus her line
	// counts as skipped.
	job := e.runDirectoryImport()
	if job["state"] != "completed" || job["total"] != float64(len(dirPeople)) || job["passed"] != float64(2) ||
		job["skipped"] != float64(1) || job["failed"] != float64(2) {
		t.Fatalf("first import %v", job)
	}
	codes := map[string]bool{}
	for _, v := range job["errors"].([]any) {
		codes[v.(map[string]any)["code"].(string)] = true
	}
	if !codes[importer.CodeRequired] || !codes[importer.CodeInvalidEmail] {
		t.Fatalf("errors %v", job["errors"])
	}
	for _, mail := range []string{dirGrace, dirLinus} {
		idf, err := e.s.Q().FindSignInIdentifier(ctx, e.tn.ID, "email", mail)
		if err != nil || idf.Verified || idf.Source != store.IdentifierSourceImport {
			t.Fatalf("identifier of %s: %+v %v", mail, idf, err)
		}
		if creds, err := e.s.Q().ListCredentials(ctx, e.tn.ID, idf.IdentityID); err != nil || len(creds) != 0 {
			t.Fatalf("credentials of %s: %+v %v", mail, creds, err)
		}
	}
	// A second import makes no duplicate identities.
	job = e.runDirectoryImport()
	if job["state"] != "completed" || job["passed"] != float64(0) || job["skipped"] != float64(3) || job["failed"] != float64(2) {
		t.Fatalf("second import %v", job)
	}

	// The module read the secret through the core, with an audit event.
	evs, _, err := e.s.Q().ListAuditEvents(ctx, e.tn.ID, store.AuditFilter{Action: modaccess.ActionSecretRead}, store.Page{Limit: 100})
	if err != nil || len(evs) == 0 || !strings.Contains(string(evs[0].Details), "directory.ldap") {
		t.Fatalf("audit events of the secret: %d %v", len(evs), err)
	}

	sources := map[string]string{"logs": buf.String()}
	for _, table := range []string{"audit_events", "outbox", "flows", "risk_signals", "identity_imports"} {
		var text string
		if err := e.s.Pool().QueryRow(ctx, `SELECT coalesce(string_agg(t::text, ' '), '') FROM `+table+` t`).Scan(&text); err != nil {
			t.Fatal(err)
		}
		sources[table] = text
	}
	for name, text := range sources {
		for _, pw := range []string{dirAdaPW, dirWrongPW, d.bindPW} {
			if strings.Contains(text, pw) {
				t.Errorf("%s contains a password", name)
			}
		}
	}
	for _, v := range []string{dirAda, dirGrace, dirLinus, "Ada Lovelace", "not-an-address"} {
		if strings.Contains(sources["logs"], v) || strings.Contains(sources["identity_imports"], v) {
			t.Errorf("the logs or the jobs contain the value %s", v)
		}
	}
}

// ldaptestEntries returns the entries of the scenario for the test server.
func ldaptestEntries(base, bindDN string) []ldaptest.Entry {
	out := []ldaptest.Entry{{DN: bindDN, Password: dirSvcPW, Attributes: map[string][]string{"objectClass": {"applicationProcess"}}}}
	for _, p := range dirPeople {
		attrs := map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {p.uid}, "cn": {p.name}, "sn": {p.uid}}
		if p.mail != "" {
			attrs["mail"] = []string{p.mail}
		}
		out = append(out, ldaptest.Entry{DN: "uid=" + p.uid + ",ou=people," + base, Password: p.password, Attributes: attrs})
	}
	return out
}

// TestDirectoryE2E is acceptance criterion 1 with the LDAP server of the tests, with
// LDAPS. The deployment permits the network 127.0.0.1/32.
func TestDirectoryE2E(t *testing.T) {
	const base, bind = "dc=example,dc=org", "cn=oathid,ou=services,dc=example,dc=org"
	srv := ldaptest.New(t, ldaptest.LDAPS, ldaptestEntries(base, bind)...)
	e := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, OutboundAllowedNetworks: "127.0.0.1/32"})
	directoryScenario(t, e, dirTarget{url: srv.URL(), caPEM: srv.CAPEM(), baseDN: base, bindDN: bind, bindPW: dirSvcPW})
	for _, b := range srv.Binds() {
		if !b.TLS || b.Empty {
			t.Fatalf("a bind without TLS or with an empty password: %+v", b)
		}
	}
}

// Acceptance criterion 2 through the Admin API: outside the dev role, ldap://
// without start_tls gets conflict, and OathID makes no connection and no job. The dev
// role accepts it. A directory on a private address gets conflict without
// OATHID_OUTBOUND_ALLOWED_NETWORKS. A tenant without a directory module, and a hook
// with the module directory without a directory module, get an error.
func TestDirectoryRefusalsE2E(t *testing.T) {
	const base, bind = "dc=example,dc=org", "cn=oathid,ou=services,dc=example,dc=org"
	plain := ldaptest.New(t, ldaptest.Plain, ldaptestEntries(base, bind)...)
	plainTarget := dirTarget{url: plain.URL(), baseDN: base, bindDN: bind, bindPW: dirSvcPW}
	noTLS := func(e *e2e) {
		t.Helper()
		e.useDirectory(plainTarget)
		if st, body := e.adminPatch(`{"settings":{"module_config":{"directory":{"start_tls":null}}}}`); st != http.StatusOK {
			t.Fatalf("remove start_tls: %d %s", st, body)
		}
	}

	e := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, OutboundAllowedNetworks: "127.0.0.1/32"})
	if st, out := e.startDirectoryImport(); st != http.StatusConflict || out["code"] != "conflict" {
		t.Fatalf("no directory module: %d %v", st, out)
	}
	st, body := e.adminPatch(`{"settings":{"hooks":{"migrate_credential":{"module":"directory"}}}}`)
	if st != http.StatusBadRequest || !strings.Contains(string(body), "/settings/hooks/migrate_credential/module") {
		t.Fatalf("hook without a directory module: %d %s", st, body)
	}
	noTLS(e)
	st, out := e.startDirectoryImport()
	if st != http.StatusConflict || !strings.Contains(fmt.Sprint(out["detail"]), "start_tls") {
		t.Fatalf("ldap:// without start_tls: %d %v", st, out)
	}
	if plain.Connections() != 0 {
		t.Fatalf("%d connections without TLS", plain.Connections())
	}
	jobs, _, err := e.s.Q().ListIdentityImports(context.Background(), e.tn.ID, store.Page{Limit: 10})
	if err != nil || len(jobs) != 0 {
		t.Fatalf("jobs %d %v", len(jobs), err)
	}

	dev := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, Dev: true, OutboundAllowedNetworks: "127.0.0.1/32"})
	noTLS(dev)
	if job := dev.runDirectoryImport(); job["state"] != "completed" || job["total"] != float64(len(dirPeople)) {
		t.Fatalf("dev role: %v", job)
	}

	// A private address without the allowed networks.
	srv := ldaptest.New(t, ldaptest.LDAPS, ldaptestEntries(base, bind)...)
	closed := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true})
	closed.useDirectory(dirTarget{url: srv.URL(), caPEM: srv.CAPEM(), baseDN: base, bindDN: bind, bindPW: dirSvcPW})
	st, out = closed.startDirectoryImport()
	if st != http.StatusConflict || !strings.Contains(fmt.Sprint(out["detail"]), "does not permit") || srv.Connections() != 0 {
		t.Fatalf("private address: %d %v, %d connections", st, out, srv.Connections())
	}
}

// TestDirectoryOpenLDAPE2E is acceptance criterion 1 with an OpenLDAP server, for
// example in a container. The test runs only with these variables, and adds its
// entries in a new organizational unit under the base DN:
//   - OATHID_TEST_LDAP_URL: ldaps://host:port, or ldap://host:port with StartTLS
//   - OATHID_TEST_LDAP_CA_FILE: the CA certificate of the server in PEM
//   - OATHID_TEST_LDAP_BASE_DN, OATHID_TEST_LDAP_ADMIN_DN and
//     OATHID_TEST_LDAP_ADMIN_PASSWORD: an account that can add entries
//   - OATHID_TEST_LDAP_NETWORKS: the networks of the server, for example
//     127.0.0.1/32
func TestDirectoryOpenLDAPE2E(t *testing.T) {
	rawURL := os.Getenv("OATHID_TEST_LDAP_URL")
	if rawURL == "" {
		t.Skip("OATHID_TEST_LDAP_URL is not set")
	}
	ca, err := os.ReadFile(os.Getenv("OATHID_TEST_LDAP_CA_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	base, adminDN, adminPW := os.Getenv("OATHID_TEST_LDAP_BASE_DN"), os.Getenv("OATHID_TEST_LDAP_ADMIN_DN"), os.Getenv("OATHID_TEST_LDAP_ADMIN_PASSWORD")
	nonce := make([]byte, 4)
	_, _ = rand.Read(nonce)
	ou := "ou=oathid-test-" + hex.EncodeToString(nonce) + "," + base
	seedOpenLDAP(t, rawURL, string(ca), adminDN, adminPW, ou)
	e := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, OutboundAllowedNetworks: os.Getenv("OATHID_TEST_LDAP_NETWORKS")})
	directoryScenario(t, e, dirTarget{url: rawURL, caPEM: string(ca), baseDN: ou, bindDN: adminDN, bindPW: adminPW})
}

// openLDAP connects to the server of rawURL with TLS and binds as the admin.
func openLDAP(rawURL string, pool *x509.CertPool, adminDN, adminPW string) (*ldap.Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{ServerName: u.Hostname(), RootCAs: pool, MinVersion: tls.VersionTLS12}
	l, err := ldap.DialURL(rawURL, ldap.DialWithTLSConfig(cfg))
	if err != nil {
		return nil, err
	}
	if u.Scheme == "ldap" {
		if err := l.StartTLS(cfg); err != nil {
			_ = l.Close()
			return nil, err
		}
	}
	if err := l.Bind(adminDN, adminPW); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// seedOpenLDAP adds the organizational unit and the people of the scenario. The
// cleanup of the test removes them.
func seedOpenLDAP(t *testing.T, rawURL, ca, adminDN, adminPW, ou string) {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(ca)) {
		t.Fatal("OATHID_TEST_LDAP_CA_FILE has no certificate")
	}
	l, err := openLDAP(rawURL, pool, adminDN, adminPW)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	add := func(dn string, attrs map[string][]string) {
		t.Helper()
		r := ldap.NewAddRequest(dn, nil)
		for k, v := range attrs {
			r.Attribute(k, v)
		}
		if err := l.Add(r); err != nil {
			t.Fatalf("add %s: %v", dn, err)
		}
	}
	add(ou, map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {strings.TrimPrefix(strings.SplitN(ou, ",", 2)[0], "ou=")}})
	var dns []string
	for _, p := range dirPeople {
		attrs := map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {p.uid}, "cn": {p.name}, "sn": {p.uid}}
		if p.mail != "" {
			attrs["mail"] = []string{p.mail}
		}
		if p.password != "" {
			attrs["userPassword"] = []string{p.password}
		}
		dn := "uid=" + p.uid + "," + ou
		add(dn, attrs)
		dns = append(dns, dn)
	}
	t.Cleanup(func() {
		l, err := openLDAP(rawURL, pool, adminDN, adminPW)
		if err != nil {
			return
		}
		defer l.Close()
		for _, dn := range append(dns, ou) {
			_ = l.Del(ldap.NewDelRequest(dn, nil))
		}
	})
}
