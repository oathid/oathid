package connectors

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/oathid/oathid/ext/directory"
	"github.com/oathid/oathid/module"
)

// DirectoryLDAP is the module ID of the directory module for LDAP and Active
// Directory (record 0032, item 71).
const DirectoryLDAP = "directory.ldap"

func init() {
	module.Register(module.DirectoryV1, module.Info[directory.Directory]{
		ID:           DirectoryLDAP,
		CoreAPI:      module.CoreAPIv1_4,
		New:          newLDAPDirectory,
		Name:         "LDAP and Active Directory",
		ConfigSchema: []byte(ldapSchema),
	})
}

// ldapSchema is the configuration schema of directory.ldap. The member url gives the
// host that the module can connect to for the tenant (x-oathid-host). The member
// bind_password names the tenant secret with the password of the service account.
const ldapSchema = `{
  "type": "object",
  "properties": {
    "url": {
      "type": "string",
      "x-oathid-host": true,
      "pattern": "^ldaps?://(\\[[0-9A-Fa-f:.]+\\]|[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(:[0-9]{1,5})?/?$",
      "description": "The directory server: ldaps://host[:port], or ldap://host[:port] with start_tls. Only the dev role accepts ldap:// without start_tls."
    },
    "start_tls": {
      "type": "boolean",
      "default": false,
      "description": "Start TLS on an ldap:// connection (StartTLS) before the bind."
    },
    "base_dn": {"type": "string", "minLength": 1, "maxLength": 1024, "description": "The base DN of the search for the accounts."},
    "bind_dn": {"type": "string", "minLength": 1, "maxLength": 1024, "description": "The DN of the service account that reads the accounts."},
    "bind_password": {"type": "string", "x-oathid-secret": true, "description": "The name of the tenant secret with the password of the service account."},
    "user_filter": {
      "type": "string",
      "minLength": 3,
      "maxLength": 1024,
      "pattern": "^\\(.*\\)$",
      "description": "The LDAP filter of the accounts, for example (objectClass=inetOrgPerson)."
    },
    "login_attribute": {
      "type": "string",
      "pattern": "^[A-Za-z][A-Za-z0-9-]{0,63}$",
      "description": "The attribute that holds the identifier of the sign-in, for example mail or userPrincipalName."
    },
    "mapping": {
      "type": "object",
      "minProperties": 1,
      "maxProperties": 64,
      "propertyNames": {"pattern": "^[A-Za-z0-9_-]{1,64}$"},
      "additionalProperties": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9-]{0,63}$"},
      "description": "An object from a trait to an attribute. A trait gets the first value of its attribute."
    },
    "ca_pem": {
      "type": "string",
      "maxLength": 65536,
      "description": "The CA certificates of the directory server in PEM. Without them, the module uses the CA certificates of the system."
    },
    "timeout_ms": {
      "type": "integer",
      "minimum": 100,
      "maximum": 60000,
      "default": 5000,
      "description": "The maximum time of one operation with the directory server, in milliseconds."
    }
  },
  "required": ["url", "base_dn", "bind_dn", "bind_password", "user_filter", "login_attribute", "mapping"],
  "additionalProperties": false
}`

// LDAPConfig is the configuration of directory.ldap for a tenant: the member
// "directory" of settings.module_config.
type LDAPConfig struct {
	URL            string            `json:"url"`
	StartTLS       bool              `json:"start_tls,omitempty"`
	BaseDN         string            `json:"base_dn"`
	BindDN         string            `json:"bind_dn"`
	BindPassword   string            `json:"bind_password"`
	UserFilter     string            `json:"user_filter"`
	LoginAttribute string            `json:"login_attribute"`
	Mapping        map[string]string `json:"mapping"`
	CAPEM          string            `json:"ca_pem,omitempty"`
	TimeoutMS      int               `json:"timeout_ms,omitempty"`
}

// The defaults and limits of directory.ldap.
const (
	// ldapTimeout is the default maximum time of one operation.
	ldapTimeout = 5 * time.Second
	// ldapPageSize is the number of accounts of one page of the search (RFC 2696).
	ldapPageSize = 500
)

// ldapDirectory is the module directory.ldap. It connects to the directory server
// for each call, through Context.Dial. Thus the core examines the host and the
// address of each connection. The connection uses TLS: ldaps://, or ldap:// with
// StartTLS. Only the dev role accepts ldap:// without StartTLS.
type ldapDirectory struct {
	mc  module.Context
	dev bool
}

// newLDAPDirectory makes the module directory.ldap. The core gives it the dev role
// in the context.
func newLDAPDirectory(c module.Context) (directory.Directory, error) {
	cfg, ok := c.Value(configKey{}).(Config)
	if !ok {
		return nil, errors.New("the core gave no configuration")
	}
	return &ldapDirectory{mc: c, dev: cfg.Dev}, nil
}

// ldapTarget is a configuration after its check.
type ldapTarget struct {
	cfg     LDAPConfig
	url     *url.URL
	host    string
	addr    string
	timeout time.Duration
	roots   *x509.CertPool
}

// configError returns an error that wraps directory.ErrConfig.
func configError(format string, args ...any) error {
	return fmt.Errorf("%s: %w: %s", DirectoryLDAP, directory.ErrConfig, fmt.Sprintf(format, args...))
}

// target does a check of the configuration of a tenant.
func (d *ldapDirectory) target(raw json.RawMessage) (*ldapTarget, error) {
	var cfg LDAPConfig
	if len(raw) == 0 || json.Unmarshal(raw, &cfg) != nil {
		return nil, configError("the tenant has no valid configuration")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, configError("url must be ldaps://host[:port] or ldap://host[:port]")
	}
	t := &ldapTarget{cfg: cfg, url: u, host: u.Hostname(), timeout: ldapTimeout}
	port := u.Port()
	switch u.Scheme {
	case "ldaps":
		if cfg.StartTLS {
			return nil, configError("start_tls applies only to an ldap:// URL")
		}
		if port == "" {
			port = "636"
		}
	case "ldap":
		// The connector accepts only a connection with TLS. Only the dev role
		// accepts ldap:// without StartTLS, for a local test stack.
		if !cfg.StartTLS && !d.dev {
			return nil, configError("ldap:// without start_tls has no TLS: use ldaps:// or set start_tls")
		}
		if port == "" {
			port = "389"
		}
	default:
		return nil, configError("url must be ldaps://host[:port] or ldap://host[:port]")
	}
	t.addr = net.JoinHostPort(t.host, port)
	if cfg.BaseDN == "" || cfg.BindDN == "" || cfg.BindPassword == "" || cfg.LoginAttribute == "" || len(cfg.Mapping) == 0 {
		return nil, configError("base_dn, bind_dn, bind_password, login_attribute and mapping are necessary")
	}
	if cfg.UserFilter == "" {
		t.cfg.UserFilter = "(objectClass=*)"
	}
	if _, err := ldap.CompileFilter(t.cfg.UserFilter); err != nil {
		return nil, configError("user_filter is not a valid LDAP filter")
	}
	if cfg.TimeoutMS > 0 {
		t.timeout = time.Duration(cfg.TimeoutMS) * time.Millisecond
	}
	if cfg.CAPEM != "" {
		t.roots = x509.NewCertPool()
		if !t.roots.AppendCertsFromPEM([]byte(cfg.CAPEM)) {
			return nil, configError("ca_pem has no valid certificate")
		}
	}
	return t, nil
}

// attributes returns the attributes of the mapping, without duplicates.
func (t *ldapTarget) attributes() []string {
	var out []string
	for _, a := range t.cfg.Mapping {
		if !slices.ContainsFunc(out, func(b string) bool { return strings.EqualFold(a, b) }) {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return out
}

// account makes the account of an entry: each trait of the mapping gets the first
// value of its attribute. A trait without a value, or with a value that is not
// UTF-8 text, is not in the traits.
func (t *ldapTarget) account(e *ldap.Entry) (directory.Account, error) {
	traits := map[string]string{}
	for trait, attr := range t.cfg.Mapping {
		if vs := e.GetEqualFoldAttributeValues(attr); len(vs) > 0 && vs[0] != "" && utf8.ValidString(vs[0]) {
			traits[trait] = vs[0]
		}
	}
	raw, err := json.Marshal(traits)
	if err != nil {
		return directory.Account{}, err
	}
	return directory.Account{Traits: raw}, nil
}

// ldapErr returns an error without the diagnostic message of the server: that
// message can contain the name of an account. An error of the client (a result code
// of 200 or more, for example a network error) keeps its text.
func ldapErr(err error) error {
	var le *ldap.Error
	if !errors.As(err, &le) {
		return err
	}
	if le.ResultCode >= ldap.ErrorNetwork {
		return fmt.Errorf("LDAP client error %d (%s): %w", le.ResultCode, ldap.LDAPResultCodeMap[le.ResultCode], le.Err)
	}
	return fmt.Errorf("LDAP result code %d (%s)", le.ResultCode, ldap.LDAPResultCodeMap[le.ResultCode])
}

// open connects to the directory server of the target for the tenant, with TLS, and
// binds as the service account. The password of the service account comes from the
// tenant secret of bind_password, through Context.Secret. The connection closes when
// ctx ends. The caller closes the connection.
func (d *ldapDirectory) open(ctx context.Context, tenantID string, t *ldapTarget) (*ldap.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	conn, err := d.mc.Dial(dctx, tenantID, "tcp", t.addr)
	if err != nil {
		return nil, fmt.Errorf("%s: connect to the directory server: %w", DirectoryLDAP, err)
	}
	tlsCfg := &tls.Config{ServerName: t.host, MinVersion: tls.VersionTLS12, RootCAs: t.roots}
	var l *ldap.Conn
	if t.url.Scheme == "ldaps" {
		tc := tls.Client(conn, tlsCfg)
		if err := tc.HandshakeContext(dctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("%s: TLS handshake: %w", DirectoryLDAP, err)
		}
		l = ldap.NewConn(tc, true)
	} else {
		l = ldap.NewConn(conn, false)
	}
	l.Start()
	l.SetTimeout(t.timeout)
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	fail := func(format string, err error) (*ldap.Conn, error) {
		stop()
		_ = l.Close()
		return nil, fmt.Errorf("%s: "+format+": %w", DirectoryLDAP, err)
	}
	if t.url.Scheme == "ldap" && t.cfg.StartTLS {
		if err := l.StartTLS(tlsCfg); err != nil {
			return fail("StartTLS", ldapErr(err))
		}
	}
	pw, err := d.mc.Secret(ctx, tenantID, t.cfg.BindPassword)
	if err != nil {
		return fail("read the password of the service account", err)
	}
	if err := l.Bind(t.cfg.BindDN, pw); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return fail("bind of the service account", fmt.Errorf("%w: the directory refused bind_dn or the password", directory.ErrConfig))
		}
		return fail("bind of the service account", ldapErr(err))
	}
	return l, nil
}

// Accounts reads the accounts of user_filter under base_dn with the paged results
// control (RFC 2696), one page after the other.
func (d *ldapDirectory) Accounts(ctx context.Context, r directory.Request, page func([]directory.Account) error) error {
	t, err := d.target(r.Config)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l, err := d.open(ctx, r.TenantID, t)
	if err != nil {
		return err
	}
	defer l.Close()
	paging := ldap.NewControlPaging(ldapPageSize)
	req := ldap.NewSearchRequest(t.cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		t.cfg.UserFilter, t.attributes(), []ldap.Control{paging})
	for {
		res, err := l.Search(req)
		if err != nil {
			return fmt.Errorf("%s: search: %w", DirectoryLDAP, ldapErr(err))
		}
		accounts := make([]directory.Account, 0, len(res.Entries))
		for _, e := range res.Entries {
			a, err := t.account(e)
			if err != nil {
				return err
			}
			accounts = append(accounts, a)
		}
		if len(accounts) > 0 {
			if err := page(accounts); err != nil {
				return err
			}
		}
		pc, ok := ldap.FindControl(res.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !ok || len(pc.Cookie) == 0 {
			return nil
		}
		paging.SetCookie(pc.Cookie)
	}
}

// Authenticate finds the account whose login_attribute is the login identifier, and
// binds as that account with the password. The filter escapes the login identifier
// (RFC 4515). The module never sends a bind with an empty password: such a bind is
// an anonymous bind, and the server can accept it (RFC 4513, section 5.1.2).
func (d *ldapDirectory) Authenticate(ctx context.Context, r directory.Request, login, password string) (directory.Account, error) {
	if password == "" {
		return directory.Account{}, directory.ErrWrongPassword
	}
	t, err := d.target(r.Config)
	if err != nil {
		return directory.Account{}, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l, err := d.open(ctx, r.TenantID, t)
	if err != nil {
		return directory.Account{}, err
	}
	defer l.Close()
	filter := "(&" + t.cfg.UserFilter + "(" + t.cfg.LoginAttribute + "=" + ldap.EscapeFilter(login) + "))"
	req := ldap.NewSearchRequest(t.cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 0, false,
		filter, t.attributes(), nil)
	res, err := l.Search(req)
	switch {
	case ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded):
		return directory.Account{}, directory.ErrAmbiguous
	case err != nil:
		return directory.Account{}, fmt.Errorf("%s: search: %w", DirectoryLDAP, ldapErr(err))
	case len(res.Entries) == 0:
		return directory.Account{}, directory.ErrNoAccount
	case len(res.Entries) > 1:
		return directory.Account{}, directory.ErrAmbiguous
	}
	entry := res.Entries[0]
	if entry.DN == "" {
		return directory.Account{}, fmt.Errorf("%s: the account has no DN", DirectoryLDAP)
	}
	if err := l.Bind(entry.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return directory.Account{}, directory.ErrWrongPassword
		}
		return directory.Account{}, fmt.Errorf("%s: bind of the account: %w", DirectoryLDAP, ldapErr(err))
	}
	return t.account(entry)
}
