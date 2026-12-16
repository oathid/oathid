package connectors_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/oathid/oathid/ext/directory"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/connectors/ldaptest"
	"github.com/oathid/oathid/module"
)

// ldapCore gives directory.ldap an access with one tenant secret. Its Dial connects
// to each address: the tests of package modaccess examine the checks of the host and
// of the address.
type ldapCore struct {
	mu      sync.Mutex
	secrets map[string]string
	reads   []string
	dials   []string
}

func (c *ldapCore) Access(module.Entry) module.Access { return ldapAccess{c} }

type ldapAccess struct{ c *ldapCore }

func (a ldapAccess) Secret(_ context.Context, tenantID, name string) (string, error) {
	a.c.mu.Lock()
	defer a.c.mu.Unlock()
	a.c.reads = append(a.c.reads, tenantID+"/"+name)
	v, ok := a.c.secrets[name]
	if !ok {
		return "", module.ErrNotFound
	}
	return v, nil
}

func (a ldapAccess) HTTPClient() *http.Client { return &http.Client{} }

func (a ldapAccess) TenantHTTPClient(context.Context, string) (*http.Client, error) {
	return nil, module.ErrNotPermitted
}

func (a ldapAccess) PII(context.Context, string, string, string) (json.RawMessage, error) {
	return nil, module.ErrNotPermitted
}

func (a ldapAccess) Dial(ctx context.Context, tenantID, network, addr string) (net.Conn, error) {
	a.c.mu.Lock()
	a.c.dials = append(a.c.dials, tenantID+"/"+addr)
	a.c.mu.Unlock()
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// The values of the directory of the tests. The passwords have no part in common
// with other values.
const (
	ldapBase      = "dc=example,dc=org"
	ldapService   = "cn=oathid,ou=services,dc=example,dc=org"
	ldapServicePW = "Svc-Quartz-Meadow-71"
	ldapAdaPW     = "Ada-Harbor-Violet-29"
)

// ldapEntries returns the service account and n people.
func ldapEntries(n int) []ldaptest.Entry {
	out := []ldaptest.Entry{{DN: ldapService, Password: ldapServicePW,
		Attributes: map[string][]string{"objectClass": {"applicationProcess"}, "cn": {"oathid"}}}}
	for i := range n {
		name := fmt.Sprintf("user%03d", i)
		out = append(out, ldaptest.Entry{
			DN: "uid=" + name + ",ou=people," + ldapBase, Password: "pw-" + name,
			Attributes: map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {name},
				"mail": {name + "@example.org"}, "cn": {"User " + name}},
		})
	}
	out = append(out, ldaptest.Entry{
		DN: "uid=ada,ou=people," + ldapBase, Password: ldapAdaPW,
		Attributes: map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"ada"},
			"Mail": {"Ada.Lovelace@Example.org"}, "cn": {"Ada Lovelace"}, "jpegPhoto": {"\xff\xd8\xff"}},
	})
	return out
}

// ldapConfig returns a configuration of directory.ldap for the server.
func ldapConfig(srv *ldaptest.Server, change func(m map[string]any)) json.RawMessage {
	m := map[string]any{
		"url": srv.URL(), "base_dn": ldapBase, "bind_dn": ldapService, "bind_password": "directory-password",
		"user_filter": "(objectClass=inetOrgPerson)", "login_attribute": "mail",
		"mapping": map[string]any{"email": "mail", "name": "cn", "photo": "jpegPhoto"}, "ca_pem": srv.CAPEM(),
	}
	if strings.HasPrefix(srv.URL(), "ldap://") {
		m["start_tls"] = true
	}
	if change != nil {
		change(m)
	}
	raw, _ := json.Marshal(m)
	return raw
}

func ldapDirectory(t *testing.T, dev bool) (directory.Directory, *ldapCore) {
	t.Helper()
	core := &ldapCore{secrets: map[string]string{"directory-password": ldapServicePW}}
	d, err := connectors.NewSet(connectors.Config{Dev: dev, Core: core}).Directory(connectors.DirectoryLDAP)
	if err != nil {
		t.Fatal(err)
	}
	return d, core
}

// readAll reads all the accounts and the number of pages.
func readAll(t *testing.T, d directory.Directory, r directory.Request) ([]map[string]string, int, error) {
	t.Helper()
	var out []map[string]string
	pages := 0
	err := d.Accounts(context.Background(), r, func(accts []directory.Account) error {
		pages++
		for _, a := range accts {
			var m map[string]string
			if err := json.Unmarshal(a.Traits, &m); err != nil {
				return err
			}
			out = append(out, m)
		}
		return nil
	})
	return out, pages, err
}

// The module is in the catalog, in the slot directory without a built-in module. Its
// configuration schema marks url as the host and bind_password as a tenant secret.
func TestLDAPModuleRegistration(t *testing.T) {
	e, ok := module.Get(connectors.DirectoryLDAP)
	if !ok || e.Interface != "directory.Directory/v1" || e.Name != "LDAP and Active Directory" {
		t.Fatalf("directory.ldap: %+v %v", e, ok)
	}
	if len(e.HostMembers) != 1 || e.HostMembers[0] != "url" || len(e.Secrets) != 1 || e.Secrets[0] != "bind_password" {
		t.Fatalf("markers: hosts %v, secrets %v", e.HostMembers, e.Secrets)
	}
	if err := module.Check(module.SlotDirectory, connectors.DirectoryLDAP); err != nil {
		t.Fatal(err)
	}
	if got := module.Builtin(module.SlotDirectory); got != "" {
		t.Fatalf("built-in module of directory: %q", got)
	}
}

// Acceptance criterion 1 at the level of the module: the module reads all the
// accounts page by page, with LDAPS and with StartTLS, and makes the traits from the
// mapping. A trait gets the first value of its attribute, and a value that is not
// UTF-8 text gives no trait. The module binds as the service account with the value
// of the tenant secret, and the configuration has only the name of the secret.
func TestLDAPAccounts(t *testing.T) {
	for _, mode := range []ldaptest.Mode{ldaptest.LDAPS, ldaptest.StartTLS} {
		t.Run(mode.String(), func(t *testing.T) {
			srv := ldaptest.New(t, mode, ldapEntries(1203)...)
			d, core := ldapDirectory(t, false)
			got, pages, err := readAll(t, d, directory.Request{TenantID: "ten_1", Config: ldapConfig(srv, nil)})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1204 || pages != 3 || srv.Searches() != 3 {
				t.Fatalf("%d accounts in %d pages, %d searches", len(got), pages, srv.Searches())
			}
			ada := got[len(got)-1]
			if len(ada) != 2 || ada["email"] != "Ada.Lovelace@Example.org" || ada["name"] != "Ada Lovelace" {
				t.Fatalf("traits of ada: %v", ada)
			}
			binds := srv.Binds()
			if len(binds) != 1 || binds[0].DN != ldapService || !binds[0].OK || !binds[0].TLS {
				t.Fatalf("binds %+v", binds)
			}
			if len(core.reads) != 1 || core.reads[0] != "ten_1/directory-password" || len(core.dials) != 1 {
				t.Fatalf("secret reads %v, dials %v", core.reads, core.dials)
			}
		})
	}
}

// Acceptance criterion 2: by default, the connector accepts only connections with
// TLS. ldap:// without start_tls gets directory.ErrConfig outside the dev role, and
// the module makes no connection. The dev role accepts it. A server certificate from
// a different CA gets an error.
func TestLDAPOnlyTLS(t *testing.T) {
	plain := ldaptest.New(t, ldaptest.Plain, ldapEntries(2)...)
	noTLS := ldapConfig(plain, func(m map[string]any) { delete(m, "start_tls") })
	d, core := ldapDirectory(t, false)
	_, _, err := readAll(t, d, directory.Request{TenantID: "ten_1", Config: noTLS})
	if !errors.Is(err, directory.ErrConfig) || plain.Connections() != 0 || len(core.dials) != 0 {
		t.Fatalf("plain LDAP outside the dev role: %v, %d connections", err, plain.Connections())
	}
	if _, err := d.Authenticate(context.Background(), directory.Request{TenantID: "ten_1", Config: noTLS}, "user000@example.org", "pw-user000"); !errors.Is(err, directory.ErrConfig) {
		t.Fatalf("plain LDAP check of a password outside the dev role: %v", err)
	}
	if plain.Connections() != 0 || len(plain.Binds()) != 0 {
		t.Fatal("the module sent a password without TLS")
	}

	dev, _ := ldapDirectory(t, true)
	got, _, err := readAll(t, dev, directory.Request{TenantID: "ten_1", Config: noTLS})
	if err != nil || len(got) != 3 {
		t.Fatalf("plain LDAP in the dev role: %d accounts, %v", len(got), err)
	}

	// A server of a different CA, and start_tls with ldaps://.
	other := ldaptest.New(t, ldaptest.LDAPS, ldapEntries(1)...)
	for name, cfg := range map[string]json.RawMessage{
		"other CA":           ldapConfig(other, func(m map[string]any) { m["ca_pem"] = plain.CAPEM() }),
		"system CA":          ldapConfig(other, func(m map[string]any) { delete(m, "ca_pem") }),
		"start_tls on ldaps": ldapConfig(other, func(m map[string]any) { m["start_tls"] = true }),
	} {
		if _, _, err := readAll(t, d, directory.Request{TenantID: "ten_1", Config: cfg}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if len(other.Binds()) != 0 {
		t.Fatalf("a bind without a trusted certificate: %+v", other.Binds())
	}
}

// The check of a password: the correct password gives the account, an incorrect
// password gives ErrWrongPassword, and an unknown login gives ErrNoAccount. Two
// accounts with the login give ErrAmbiguous, without a bind as one of them.
func TestLDAPAuthenticate(t *testing.T) {
	entries := append(ldapEntries(3), ldaptest.Entry{DN: "uid=twin1,ou=people," + ldapBase, Password: "x",
		Attributes: map[string][]string{"objectClass": {"inetOrgPerson"}, "mail": {"twin@example.org"}}},
		ldaptest.Entry{DN: "uid=twin2,ou=people," + ldapBase, Password: "y",
			Attributes: map[string][]string{"objectClass": {"inetOrgPerson"}, "mail": {"twin@example.org"}}})
	srv := ldaptest.New(t, ldaptest.LDAPS, entries...)
	d, _ := ldapDirectory(t, false)
	r := directory.Request{TenantID: "ten_1", Config: ldapConfig(srv, nil)}
	ctx := context.Background()

	acct, err := d.Authenticate(ctx, r, "ada.lovelace@example.org", ldapAdaPW)
	if err != nil {
		t.Fatal(err)
	}
	var traits map[string]string
	if err := json.Unmarshal(acct.Traits, &traits); err != nil || traits["email"] != "Ada.Lovelace@Example.org" || traits["name"] != "Ada Lovelace" {
		t.Fatalf("traits %s %v", acct.Traits, err)
	}
	if _, err := d.Authenticate(ctx, r, "ada.lovelace@example.org", "Ada-Harbor-Violet-92"); !errors.Is(err, directory.ErrWrongPassword) {
		t.Fatalf("incorrect password: %v", err)
	}
	if _, err := d.Authenticate(ctx, r, "nobody@example.org", ldapAdaPW); !errors.Is(err, directory.ErrNoAccount) {
		t.Fatalf("unknown login: %v", err)
	}
	if _, err = d.Authenticate(ctx, r, "twin@example.org", "x"); !errors.Is(err, directory.ErrAmbiguous) {
		t.Fatalf("two accounts: %v", err)
	}
	for _, b := range srv.Binds() {
		if strings.HasPrefix(b.DN, "uid=twin") {
			t.Fatalf("a bind as one of two accounts: %+v", b)
		}
	}
}

// Security: the module never sends a bind with an empty password, because the server
// can accept it as an unauthenticated bind. The filter escapes the login, thus a
// login with filter characters does not find a different account.
func TestLDAPAuthenticateAttacks(t *testing.T) {
	srv := ldaptest.New(t, ldaptest.LDAPS, ldapEntries(3)...)
	d, _ := ldapDirectory(t, false)
	r := directory.Request{TenantID: "ten_1", Config: ldapConfig(srv, nil)}
	ctx := context.Background()

	// The test server accepts the bind of a DN with an empty password.
	if _, err := d.Authenticate(ctx, r, "user001@example.org", ""); !errors.Is(err, directory.ErrWrongPassword) {
		t.Fatalf("empty password: %v", err)
	}
	for _, b := range srv.Binds() {
		if b.Empty {
			t.Fatalf("a bind with an empty password: %+v", b)
		}
	}
	for _, login := range []string{"*", "user00*", "*)(uid=*", "user001@example.org)(|(mail=*"} {
		if _, err := d.Authenticate(ctx, r, login, "pw-user001"); !errors.Is(err, directory.ErrNoAccount) {
			t.Errorf("login %q: %v", login, err)
		}
	}
	filters := srv.Filters()
	if last := filters[len(filters)-1]; !strings.Contains(last, `\28`) || !strings.Contains(last, `\2a`) {
		t.Fatalf("the filter does not escape the login: %s", last)
	}
}

// The module reads the password of the service account only through the tenant
// secret: without the secret, or without an access from the core, it does not bind.
// The errors do not contain the password.
func TestLDAPBindPasswordFromSecret(t *testing.T) {
	srv := ldaptest.New(t, ldaptest.LDAPS, ldapEntries(1)...)
	d, core := ldapDirectory(t, false)
	core.secrets = map[string]string{}
	_, _, err := readAll(t, d, directory.Request{TenantID: "ten_1", Config: ldapConfig(srv, nil)})
	if !errors.Is(err, module.ErrNotFound) || len(srv.Binds()) != 0 {
		t.Fatalf("missing secret: %v, binds %+v", err, srv.Binds())
	}
	// A configuration with the password in place of the name of the secret.
	core.secrets = map[string]string{"directory-password": ldapServicePW}
	cfg := ldapConfig(srv, func(m map[string]any) { m["bind_password"] = ldapServicePW })
	_, _, err = readAll(t, d, directory.Request{TenantID: "ten_1", Config: cfg})
	if !errors.Is(err, module.ErrNotFound) || strings.Contains(err.Error(), ldapServicePW) {
		t.Fatalf("password in the configuration: %v", err)
	}
	// An incorrect password of the service account is a configuration error.
	core.secrets = map[string]string{"directory-password": "Svc-Quartz-Meadow-17"}
	_, _, err = readAll(t, d, directory.Request{TenantID: "ten_1", Config: ldapConfig(srv, nil)})
	if !errors.Is(err, directory.ErrConfig) || strings.Contains(err.Error(), "Svc-Quartz") {
		t.Fatalf("incorrect service password: %v", err)
	}
	// No core: no access to secrets.
	noCore, err := connectors.NewSet(connectors.Config{}).Directory(connectors.DirectoryLDAP)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readAll(t, noCore, directory.Request{TenantID: "ten_1", Config: ldapConfig(srv, nil)}); !errors.Is(err, module.ErrNoCore) {
		t.Fatalf("no core: %v", err)
	}
	for _, b := range srv.Binds() {
		if b.OK {
			t.Fatalf("a bind passed: %+v", b)
		}
	}
}

// A configuration that is not usable gives directory.ErrConfig, without a
// connection.
func TestLDAPConfigErrors(t *testing.T) {
	srv := ldaptest.New(t, ldaptest.LDAPS, ldapEntries(1)...)
	d, _ := ldapDirectory(t, false)
	for name, change := range map[string]func(m map[string]any){
		"no config":   nil,
		"http URL":    func(m map[string]any) { m["url"] = "https://127.0.0.1:1" },
		"URL path":    func(m map[string]any) { m["url"] = srv.URL() + "/dc=example" },
		"user info":   func(m map[string]any) { m["url"] = "ldaps://u:p@127.0.0.1:1" },
		"filter":      func(m map[string]any) { m["user_filter"] = "(objectClass=person" },
		"no mapping":  func(m map[string]any) { delete(m, "mapping") },
		"no base DN":  func(m map[string]any) { delete(m, "base_dn") },
		"invalid PEM": func(m map[string]any) { m["ca_pem"] = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n" },
	} {
		cfg := ldapConfig(srv, change)
		if name == "no config" {
			cfg = nil
		}
		if _, _, err := readAll(t, d, directory.Request{TenantID: "ten_1", Config: cfg}); !errors.Is(err, directory.ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if srv.Connections() != 0 {
		t.Fatalf("%d connections", srv.Connections())
	}
}
