package modaccess_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/modaccess"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/upstream"
	"github.com/oathid/oathid/module"
)

// The test modules:
//   - sms.test_perm declares the secret member api_token, the host 127.0.0.1 and two
//     PII fields.
//   - sms.test_other has the same secret member and no other declaration.
const (
	permModule  = "sms.test_perm"
	otherModule = "sms.test_other"
)

// contexts keeps the module.Context of each test module after module.New.
var contexts sync.Map

type nopSMS struct{}

func (nopSMS) Send(context.Context, sms.Message) error { return nil }

func init() {
	schema := json.RawMessage(`{"type": "object", "properties": {
		"api_token": {"type": "string", "x-oathid-secret": true},
		"region": {"type": "string"}}, "additionalProperties": false}`)
	for _, m := range []module.Info[sms.Sender]{
		{ID: permModule, Hosts: []string{"127.0.0.1"}, PII: []string{"traits.name", module.PIIEmail}},
		{ID: otherModule},
	} {
		id := m.ID
		m.CoreAPI, m.ConfigSchema = module.CoreAPIv1_2, schema
		m.New = func(c module.Context) (sms.Sender, error) {
			contexts.Store(id, c)
			return nopSMS{}, nil
		}
		module.Register(module.SMSSenderV1, m)
	}
}

type env struct {
	t    *testing.T
	s    *store.Store
	mk   *keys.MasterKey
	core *modaccess.Core
}

func newEnv(t *testing.T) *env {
	t.Helper()
	s := storetest.New(t)
	mk := storetest.MasterKey(t)
	return &env{t: t, s: s, mk: mk, core: modaccess.New(s, mk)}
}

// moduleContext makes the module with the core and returns the module.Context that
// the module got.
func (e *env) moduleContext(id string) module.Context {
	e.t.Helper()
	if _, err := module.New(module.SMSSenderV1, id, module.Context{Core: e.core}); err != nil {
		e.t.Fatal(err)
	}
	c, _ := contexts.Load(id)
	return c.(module.Context)
}

// tenant makes a tenant with the module of the slot sms.provider and its
// configuration.
func (e *env) tenant(id, smsModule, config string) {
	e.t.Helper()
	settings := store.TenantSettings{}
	if smsModule != "" {
		settings.Modules = map[string]string{module.SlotSMSProvider: smsModule}
	}
	if config != "" {
		settings.ModuleConfig = map[string]json.RawMessage{module.SlotSMSProvider: json.RawMessage(config)}
	}
	err := e.s.Q().CreateTenant(context.Background(), &store.Tenant{ID: id, Slug: strings.ReplaceAll(id, "_", "-"), Name: id,
		Issuer: "https://" + id + ".example.com", UIURL: "https://" + id + ".example.com/ui", Settings: settings})
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) secret(tenantID, name, value string) {
	e.t.Helper()
	if _, _, err := e.s.Q().PutTenantSecret(context.Background(), tenantID, name, modaccess.SealSecret(e.mk, tenantID, name, value)); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) events(tenantID, action string) []*store.AuditEvent {
	e.t.Helper()
	evs, _, err := e.s.Q().ListAuditEvents(context.Background(), tenantID, store.AuditFilter{Action: action}, store.Page{Limit: 200})
	if err != nil {
		e.t.Fatal(err)
	}
	return evs
}

// captureLogs sends the default log to a buffer until the end of the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

const secretValue = "s3cret-value-test-only"

// A module reads a tenant secret only if its configuration for the tenant names the
// secret in a member with "x-oathid-secret": true. Each other read gets
// module.ErrNotPermitted and no value. Each read writes an audit event without the
// value.
func TestSecretReadNeedsTheConfiguration(t *testing.T) {
	e := newEnv(t)
	logs := captureLogs(t)
	ctx := context.Background()
	e.tenant("ten_a", permModule, `{"api_token": "gw_token", "region": "eu"}`)
	e.secret("ten_a", "gw_token", secretValue)
	e.secret("ten_a", "other_secret", "other-value-test-only")
	c := e.moduleContext(permModule)

	v, err := c.Secret(ctx, "ten_a", "gw_token")
	if err != nil || v != secretValue {
		t.Fatalf("the read of the named secret: %q %v", v, err)
	}
	evs := e.events("ten_a", modaccess.ActionSecretRead)
	if len(evs) != 1 || *evs[0].TargetID != "gw_token" || evs[0].TargetType != "secret" || evs[0].ActorType != audit.ActorSystem {
		t.Fatalf("audit events %+v", evs)
	}
	var details map[string]any
	if err := json.Unmarshal(evs[0].Details, &details); err != nil || len(details) != 1 || details["module_id"] != permModule {
		t.Fatalf("details %s", evs[0].Details)
	}

	// The attacks:
	//   - A secret that the configuration does not name.
	//   - The secret of a tenant that does not use the module.
	//   - A secret that the configuration of a different module names.
	e.tenant("ten_b", "", "")
	e.secret("ten_b", "gw_token", secretValue)
	e.tenant("ten_c", otherModule, `{"api_token": "gw_token"}`)
	e.secret("ten_c", "gw_token", secretValue)
	for _, c2 := range []struct{ tenant, name string }{
		{"ten_a", "other_secret"},
		{"ten_a", "region"},
		{"ten_b", "gw_token"},
		{"ten_c", "gw_token"},
		{"ten_nothere", "gw_token"},
	} {
		v, err := c.Secret(ctx, c2.tenant, c2.name)
		if !errors.Is(err, module.ErrNotPermitted) || v != "" {
			t.Errorf("%s %s: %q %v, want ErrNotPermitted", c2.tenant, c2.name, v, err)
		}
		if err != nil && strings.Contains(err.Error(), "value-test-only") {
			t.Errorf("the error has the value: %v", err)
		}
	}
	for _, tid := range []string{"ten_a", "ten_b", "ten_c"} {
		if n := len(e.events(tid, modaccess.ActionSecretRead)); n != map[string]int{"ten_a": 1}[tid] {
			t.Errorf("%s: %d audit events of reads", tid, n)
		}
	}
	// The other module reads the secret that its configuration names.
	if v, err := e.moduleContext(otherModule).Secret(ctx, "ten_c", "gw_token"); err != nil || v != secretValue {
		t.Fatalf("the other module: %q %v", v, err)
	}

	// A named secret that does not exist.
	e.tenant("ten_d", permModule, `{"api_token": "missing"}`)
	if _, err := c.Secret(ctx, "ten_d", "missing"); !errors.Is(err, module.ErrNotFound) {
		t.Fatalf("a missing secret: %v", err)
	}
	if strings.Contains(logs.String(), "value-test-only") {
		t.Fatalf("the log has a secret value:\n%s", logs)
	}
	if !strings.Contains(logs.String(), "a module access was refused") {
		t.Fatalf("the log has no refusal:\n%s", logs)
	}
}

// The encryption binds the value to the tenant ID and the name. Thus a value in a
// different row does not decrypt.
func TestSecretValueIsBoundToItsRow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.tenant("ten_a", permModule, `{"api_token": "gw_token"}`)
	e.tenant("ten_b", permModule, `{"api_token": "gw_token"}`)
	e.secret("ten_a", "gw_token", secretValue)
	a, err := e.s.Q().GetTenantSecret(ctx, "ten_a", "gw_token")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(a.ValueEnc, []byte(secretValue)) {
		t.Fatal("the store has the value without encryption")
	}
	if _, _, err := e.s.Q().PutTenantSecret(ctx, "ten_b", "gw_token", a.ValueEnc); err != nil {
		t.Fatal(err)
	}
	c := e.moduleContext(permModule)
	if v, err := c.Secret(ctx, "ten_b", "gw_token"); err == nil || v != "" {
		t.Fatalf("the value of a different tenant: %q %v", v, err)
	}
	if v, err := c.Secret(ctx, "ten_a", "gw_token"); err != nil || v != secretValue {
		t.Fatalf("the value of the tenant: %q %v", v, err)
	}
}

// The HTTP client of a module refuses each request to a host that the module did
// not declare. The server gets no request.
func TestOutboundCallToUndeclaredHostFails(t *testing.T) {
	e := newEnv(t)
	logs := captureLogs(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	declared := srv.URL + "/send?token=" + secretValue
	// localhost is the same server: only the host check stops the request.
	undeclared := "http://localhost:" + u.Port() + "/send?token=" + secretValue

	// The outbound rule applies to the client of the declared hosts: a loopback
	// address needs a permitted network.
	c := e.moduleContext(permModule)
	if _, err := c.HTTPClient().Get(declared); !errors.Is(err, outbound.ErrBlockedAddress) || calls.Load() != 0 {
		t.Fatalf("the declared host without a permitted network: %v, %d calls", err, calls.Load())
	}
	e.core = modaccess.New(e.s, e.mk, modaccess.Upstream(upstream.Config{
		Policy: outbound.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}),
	}))
	c = e.moduleContext(permModule)
	resp, err := c.HTTPClient().Get(declared)
	if err != nil {
		t.Fatalf("the declared host: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || calls.Load() != 1 {
		t.Fatalf("the declared host: %d, %d calls", resp.StatusCode, calls.Load())
	}

	for _, target := range []string{undeclared, "http://127.0.0.2:" + u.Port() + "/"} {
		req, err := http.NewRequest(http.MethodPost, target, strings.NewReader("body"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.HTTPClient().Do(req); !errors.Is(err, module.ErrNotPermitted) {
			t.Fatalf("%s: %v, want ErrNotPermitted", target, err)
		}
	}
	// A module without hosts can call no host.
	if _, err := e.moduleContext(otherModule).HTTPClient().Get(declared); !errors.Is(err, module.ErrNotPermitted) {
		t.Fatalf("a module without hosts: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("the server got %d requests, want 1", calls.Load())
	}
	// A change of a copy of the client does not change the client of the module.
	cl := c.HTTPClient()
	cl.Transport = http.DefaultTransport
	if _, err := c.HTTPClient().Get(undeclared); !errors.Is(err, module.ErrNotPermitted) {
		t.Fatalf("after a change of a copy: %v", err)
	}
	if !strings.Contains(logs.String(), "an outbound call of a module was refused") || !strings.Contains(logs.String(), "host=localhost") {
		t.Fatalf("the log has no refusal:\n%s", logs)
	}
	if strings.Contains(logs.String(), secretValue) {
		t.Fatalf("the log has the query of the URL:\n%s", logs)
	}
}

// Each read of a declared PII field writes an audit event with the module ID, the
// field, the tenant and the identity, without the value. A field that the module
// did not declare gets module.ErrNotPermitted and no audit event.
func TestPIIReadWritesAuditEvent(t *testing.T) {
	e := newEnv(t)
	logs := captureLogs(t)
	ctx := context.Background()
	q := e.s.Q()
	e.tenant("ten_a", permModule, `{"api_token": "gw_token"}`)
	if err := q.CreateSchema(ctx, &store.IdentitySchema{TenantID: "ten_a", ID: "sch_a", Name: "a", Schema: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	ident := &store.Identity{TenantID: "ten_a", ID: "idn_ada", SchemaID: "sch_a", State: "active",
		Traits:      json.RawMessage(`{"name": "Ada Lovelace", "birthdate": "1815-12-10"}`),
		Identifiers: []store.Identifier{{Type: "email", Value: "ada@example.com"}}}
	if err := q.CreateIdentity(ctx, ident); err != nil {
		t.Fatal(err)
	}
	c := e.moduleContext(permModule)

	// An access with an actor in the context keeps the actor.
	actx := audit.WithActor(ctx, audit.Actor{Type: audit.ActorIdentity, ID: "idn_ada"})
	for _, f := range []struct{ field, want string }{
		{"traits.name", `"Ada Lovelace"`},
		{module.PIIEmail, `["ada@example.com"]`},
	} {
		v, err := c.PII(actx, "ten_a", "idn_ada", f.field)
		if err != nil || string(v) != f.want {
			t.Fatalf("%s: %s %v", f.field, v, err)
		}
	}
	evs := e.events("ten_a", modaccess.ActionPIIRead)
	if len(evs) != 2 {
		t.Fatalf("audit events %+v", evs)
	}
	fields := map[string]bool{}
	for _, ev := range evs {
		var d map[string]any
		if err := json.Unmarshal(ev.Details, &d); err != nil || len(d) != 2 || d["module_id"] != permModule {
			t.Fatalf("details %s", ev.Details)
		}
		fields[d["field"].(string)] = true
		if ev.TargetType != "identity" || *ev.TargetID != "idn_ada" || ev.ActorType != audit.ActorIdentity || ev.TenantID != "ten_a" {
			t.Fatalf("event %+v", ev)
		}
		raw, _ := json.Marshal(ev)
		if bytes.Contains(raw, []byte("Ada Lovelace")) || bytes.Contains(raw, []byte("ada@example.com")) {
			t.Fatalf("the audit event has the value: %s", raw)
		}
	}
	if !fields["traits.name"] || !fields[module.PIIEmail] {
		t.Fatalf("fields %v", fields)
	}

	// The attacks: a field that the module did not declare, and a tenant that does not
	// use the module.
	e.tenant("ten_b", "", "")
	for _, f := range []struct{ tenant, field string }{
		{"ten_a", "traits.birthdate"},
		{"ten_a", module.PIIPhone},
		{"ten_a", "traits"},
		{"ten_b", "traits.name"},
	} {
		if v, err := c.PII(ctx, f.tenant, "idn_ada", f.field); !errors.Is(err, module.ErrNotPermitted) || v != nil {
			t.Errorf("%s %s: %s %v, want ErrNotPermitted", f.tenant, f.field, v, err)
		}
	}
	if n := len(e.events("ten_a", modaccess.ActionPIIRead)); n != 2 {
		t.Fatalf("%d audit events after the refusals, want 2", n)
	}

	// A trait that the identity does not have is null. The read writes an audit
	// event with the system actor: the context has no actor.
	ident.Traits = json.RawMessage(`{"birthdate": "1815-12-10"}`)
	if err := q.UpdateIdentity(ctx, ident, ident.Version); err != nil {
		t.Fatal(err)
	}
	if v, err := c.PII(ctx, "ten_a", "idn_ada", "traits.name"); err != nil || string(v) != "null" {
		t.Fatalf("a missing trait: %s %v", v, err)
	}
	if evs := e.events("ten_a", modaccess.ActionPIIRead); len(evs) != 3 || evs[0].ActorType != audit.ActorSystem {
		t.Fatalf("audit events %+v", evs)
	}
	if _, err := c.PII(ctx, "ten_a", "idn_nothere", "traits.name"); !errors.Is(err, module.ErrNotFound) {
		t.Fatalf("an unknown identity: %v", err)
	}
	if strings.Contains(logs.String(), "Ada") || strings.Contains(logs.String(), "ada@example.com") {
		t.Fatalf("the log has personal data:\n%s", logs)
	}
}
