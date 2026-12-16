// Package modaccess gives each module the accesses that it declared (issue #30): the
// tenant secrets that its configuration names, the outbound hosts and the PII
// fields. It enforces each declaration, and it writes each read of a secret or a PII
// field to the audit log of the tenant. Record 0011 gives the extension system.
//
// The host of a member with "x-oathid-host": true of the configuration of a module
// is an outbound host of the module. The module can call it only for the tenant of
// the configuration (record 0032, item 72). The client and the dialer for these
// hosts use the rules of package upstream (record 0032, items 19 and 70).
//
// Core implements module.Core. The core sets it in the module.Context of each
// module that it makes.
package modaccess

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/modconfig"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/upstream"
	"github.com/oathid/oathid/module"
)

// The audit actions of the accesses of the modules. The details have the module ID
// and, for a PII field, the field. They never have a value.
const (
	// ActionSecretRead is a read of a tenant secret. The target is the secret.
	ActionSecretRead = "module.secret_read"
	// ActionPIIRead is a read of a PII field. The target is the identity.
	ActionPIIRead = "module.pii_read"
)

// ClientTimeout is the timeout of an outbound request of a module.
const ClientTimeout = 10 * time.Second

// Core gives each module the accesses that it declared.
type Core struct {
	store *store.Store
	mk    *keys.MasterKey
	// upstream is the configuration of the client and the dialer of the hosts of
	// the tenants.
	upstream upstream.Config
	// transport is the transport of the clients of TenantHTTPClient. All modules
	// and tenants use it, thus the connections stay open for the next call. The
	// guard of a client examines each request before the transport gets it.
	transport http.RoundTripper
}

// An Option changes a value of the Core of New.
type Option func(*Core)

// Upstream sets the configuration of the client and the dialer of
// Context.HTTPClient, Context.TenantHTTPClient and Context.Dial: the outbound rule
// with the permitted networks (OATHID_OUTBOUND_ALLOWED_NETWORKS) and, in the dev
// role only, http. The timeout of the configuration is the timeout of one request.
// Without Upstream, the client uses https only and refuses each private network.
func Upstream(cfg upstream.Config) Option { return func(c *Core) { c.upstream = cfg } }

// New makes the core part for the accesses of the modules. mk decrypts the tenant
// secrets.
func New(s *store.Store, mk *keys.MasterKey, opts ...Option) *Core {
	c := &Core{store: s, mk: mk}
	for _, o := range opts {
		o(c)
	}
	if c.upstream.Timeout <= 0 {
		c.upstream.Timeout = ClientTimeout
	}
	c.transport = upstream.NewClient(c.upstream).Transport
	return c
}

// Access returns the access of the module of the entry.
func (c *Core) Access(e module.Entry) module.Access {
	client := hooks.OutboundClient(c.upstream.Policy, ClientTimeout)
	client.Transport = GuardHosts(e.ID, e.Hosts, client.Transport)
	return &access{core: c, e: e, client: client}
}

// access is the access of one module.
type access struct {
	core   *Core
	e      module.Entry
	client *http.Client
}

// HTTPClient returns a copy of the client of the module. Thus a change of the copy
// does not change the client of a different call.
func (a *access) HTTPClient() *http.Client {
	c := *a.client
	return &c
}

// TenantHTTPClient returns a client for the declared hosts of the module and the
// hosts of its configuration for the tenant. The client uses the rules of package
// upstream, and it does not follow redirects.
func (a *access) TenantHTTPClient(ctx context.Context, tenantID string) (*http.Client, error) {
	hosts, err := a.tenantHosts(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout:   a.core.upstream.Timeout,
		Transport: hostGuard{module: a.e.ID, tenant: tenantID, hosts: hosts, next: a.core.transport},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// Dial connects to the address for the tenant. The host must be a declared host of
// the module or a host of its configuration for the tenant. The dialer of package
// upstream examines the address of the connection.
func (a *access) Dial(ctx context.Context, tenantID, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("modaccess: the address is not a host and a port: %w", err)
	}
	hosts, err := a.tenantHosts(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if !module.MatchHost(hosts, host) {
		if len(host) > maxLoggedHost {
			host = host[:maxLoggedHost]
		}
		slog.WarnContext(ctx, "an outbound connection of a module was refused", "module", a.e.ID, "host", host, "tenant", tenantID)
		return nil, fmt.Errorf("%w: the module %s cannot connect to the host %q for the tenant", module.ErrNotPermitted, a.e.ID, host)
	}
	return a.core.upstream.DialContext(ctx, network, address)
}

// tenantHosts returns the declared hosts of the module and the hosts of its
// configuration for the tenant: the members with "x-oathid-host": true. The core
// reads the configuration from the store: the module cannot add a host.
func (a *access) tenantHosts(ctx context.Context, tenantID string) ([]string, error) {
	hosts := slices.Clone(a.e.Hosts)
	t, err := a.core.store.Q().GetTenant(ctx, tenantID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, a.refuse(ctx, "host", tenantID, "", "the tenant does not exist")
	}
	if err != nil {
		return nil, fmt.Errorf("modaccess: read the tenant: %w", err)
	}
	for _, r := range modconfig.HostRefs(t.Settings.Modules, t.Settings.ModuleConfig) {
		if r.Module == a.e.ID && !slices.Contains(hosts, r.Host) {
			hosts = append(hosts, r.Host)
		}
	}
	return hosts, nil
}

// Secret returns the value of the tenant secret with the name. The configuration of
// the module for the tenant must name the secret in a member with
// "x-oathid-secret": true.
func (a *access) Secret(ctx context.Context, tenantID, name string) (string, error) {
	q := a.core.store.Q()
	t, err := q.GetTenant(ctx, tenantID)
	if errors.Is(err, store.ErrNotFound) {
		return "", a.refuse(ctx, "secret", tenantID, name, "the tenant does not exist")
	}
	if err != nil {
		return "", fmt.Errorf("modaccess: read the tenant: %w", err)
	}
	if !a.namesSecret(t, name) {
		return "", a.refuse(ctx, "secret", tenantID, name, "the configuration of the module for the tenant does not name the secret")
	}
	s, err := q.GetTenantSecret(ctx, tenantID, name)
	if errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("%w: the tenant has no secret %s", module.ErrNotFound, name)
	}
	if err != nil {
		return "", fmt.Errorf("modaccess: read the secret %s: %w", name, err)
	}
	value, err := OpenSecret(a.core.mk, tenantID, name, s.ValueEnc)
	if err != nil {
		return "", fmt.Errorf("modaccess: decrypt the secret %s: %w", name, err)
	}
	// Without the audit event, the module gets no value.
	err = a.audit(ctx, q, tenantID, audit.Entry{Action: ActionSecretRead, TargetType: "secret", TargetID: name,
		Details: map[string]any{"module_id": a.e.ID}})
	if err != nil {
		return "", fmt.Errorf("modaccess: write the audit event: %w", err)
	}
	return value, nil
}

// namesSecret tells if the configuration of the module for the tenant names the
// secret.
func (a *access) namesSecret(t *store.Tenant, name string) bool {
	for _, r := range modconfig.SecretRefs(t.Settings.Modules, t.Settings.ModuleConfig) {
		if r.Module == a.e.ID && r.Name == name {
			return true
		}
	}
	return false
}

// PII returns the value of a PII field of an identity. The module must declare the
// field, and the tenant must use the module in a slot.
func (a *access) PII(ctx context.Context, tenantID, identityID, field string) (json.RawMessage, error) {
	if !slices.Contains(a.e.PII, field) {
		return nil, a.refuse(ctx, "pii", tenantID, field, "the module did not declare the field")
	}
	q := a.core.store.Q()
	t, err := q.GetTenant(ctx, tenantID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, a.refuse(ctx, "pii", tenantID, field, "the tenant does not exist")
	}
	if err != nil {
		return nil, fmt.Errorf("modaccess: read the tenant: %w", err)
	}
	if !usesModule(t.Settings.Modules, a.e.ID) {
		return nil, a.refuse(ctx, "pii", tenantID, field, "the tenant does not use the module")
	}
	i, err := q.GetIdentity(ctx, tenantID, identityID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("%w: the tenant has no identity %s", module.ErrNotFound, identityID)
	}
	if err != nil {
		return nil, fmt.Errorf("modaccess: read the identity: %w", err)
	}
	v, err := fieldValue(i, field)
	if err != nil {
		return nil, err
	}
	// Without the audit event, the module gets no value.
	err = a.audit(ctx, q, tenantID, audit.Entry{Action: ActionPIIRead, TargetType: "identity", TargetID: identityID,
		Details: map[string]any{"module_id": a.e.ID, "field": field}})
	if err != nil {
		return nil, fmt.Errorf("modaccess: write the audit event: %w", err)
	}
	return v, nil
}

// usesModule tells if a slot of the tenant selects the module.
func usesModule(modules map[string]string, id string) bool {
	for _, slot := range module.Slots() {
		if module.Selected(modules, slot) == id {
			return true
		}
	}
	return false
}

// fieldValue returns the value of a PII field of the identity as JSON.
func fieldValue(i *store.Identity, field string) (json.RawMessage, error) {
	if typ, ok := strings.CutPrefix(field, "identifiers."); ok {
		values := []string{}
		for _, idf := range i.Identifiers {
			if idf.Type == typ {
				values = append(values, idf.Value)
			}
		}
		return json.Marshal(values)
	}
	name := strings.TrimPrefix(field, "traits.")
	var traits map[string]json.RawMessage
	if len(i.Traits) > 0 {
		if err := json.Unmarshal(i.Traits, &traits); err != nil {
			return nil, errors.New("modaccess: the traits of the identity are not a JSON object")
		}
	}
	if v, ok := traits[name]; ok {
		return v, nil
	}
	return json.RawMessage("null"), nil
}

// audit writes the audit event of an access. An access without an actor in the
// context, for example in the outbox worker, has the system actor.
func (a *access) audit(ctx context.Context, q *store.Q, tenantID string, e audit.Entry) error {
	if !audit.HasActor(ctx) {
		e.Actor = audit.Actor{Type: audit.ActorSystem}
	}
	return audit.Write(ctx, q, tenantID, e)
}

// refuse writes a warning to the log and returns the error of a refused access. The
// log has the name of the secret or of the field, never a value.
func (a *access) refuse(ctx context.Context, kind, tenantID, name, cause string) error {
	slog.WarnContext(ctx, "a module access was refused", "module", a.e.ID, "kind", kind, "name", name, "tenant", tenantID, "cause", cause)
	return fmt.Errorf("%w: %s %s: %s", module.ErrNotPermitted, kind, name, cause)
}

// secretAD returns the data that binds the encryption of a tenant secret to its
// tenant and its name.
func secretAD(tenantID, name string) string { return tenantID + ":" + name + ":tenant_secret" }

// SealSecret encrypts the value of a tenant secret with the master key. The
// encryption binds the value to the tenant ID and the name.
func SealSecret(mk *keys.MasterKey, tenantID, name, value string) []byte {
	return mk.Seal([]byte(value), secretAD(tenantID, name))
}

// OpenSecret decrypts the value of a tenant secret.
func OpenSecret(mk *keys.MasterKey, tenantID, name string, enc []byte) (string, error) {
	b, err := mk.Open(enc, secretAD(tenantID, name))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// maxLoggedHost is the maximum length of a host in the log.
const maxLoggedHost = 253

// GuardHosts returns a transport that sends a request through next only if two
// conditions are true:
//   - The scheme of the URL is http or https.
//   - The host of the URL is one of the hosts of the module (module.MatchHost).
//
// For a different request, it returns an error that wraps module.ErrNotPermitted.
// Then next gets no request. next must examine the addresses of its connections,
// as the dialer of hooks.OutboundClient does.
func GuardHosts(moduleID string, hosts []string, next http.RoundTripper) http.RoundTripper {
	return hostGuard{module: moduleID, hosts: slices.Clone(hosts), next: next}
}

type hostGuard struct {
	module string
	// tenant is the tenant of a client of TenantHTTPClient, or empty.
	tenant string
	hosts  []string
	next   http.RoundTripper
}

func (g hostGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Hostname()
	if (req.URL.Scheme == "http" || req.URL.Scheme == "https") && module.MatchHost(g.hosts, host) {
		return g.next.RoundTrip(req)
	}
	if req.Body != nil {
		req.Body.Close()
	}
	if len(host) > maxLoggedHost {
		host = host[:maxLoggedHost]
	}
	// The log has the host, not the path or the query: they can contain a secret.
	if g.tenant != "" {
		slog.WarnContext(req.Context(), "an outbound call of a module was refused", "module", g.module, "host", host, "tenant", g.tenant)
		return nil, fmt.Errorf("%w: the host %q is not a declared host of the module %s or a host of its configuration for the tenant",
			module.ErrNotPermitted, host, g.module)
	}
	slog.WarnContext(req.Context(), "an outbound call of a module was refused", "module", g.module, "host", host)
	return nil, fmt.Errorf("%w: the module %s did not declare the host %q", module.ErrNotPermitted, g.module, host)
}
