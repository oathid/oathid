package module_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oathid/oathid/ext/keys"
	"github.com/oathid/oathid/module"
)

// The registry keeps the declarations of a module: the name, the hosts and the PII
// fields. It also keeps the members of the configuration schema that name a tenant
// secret.
func TestDeclarations(t *testing.T) {
	hosts := []string{"api.example.com", "*.gateway.example", "192.0.2.10", "2001:db8::1"}
	pii := []string{"traits.name", module.PIIPhone}
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_declared", CoreAPI: module.CoreAPIv1_2, New: newDriver,
		Name: "Test HSM", Hosts: hosts, PII: pii,
		ConfigSchema: []byte(`{"type": "object", "properties": {
			"token": {"type": "string", "x-oathid-secret": true},
			"api_key": {"type": "string", "x-oathid-secret": true},
			"region": {"type": "string"}}}`)})
	e, ok := module.Get("keys.test_declared")
	if !ok || e.Name != "Test HSM" || !slices.Equal(e.Hosts, hosts) || !slices.Equal(e.PII, pii) ||
		!slices.Equal(e.Secrets, []string{"api_key", "token"}) {
		t.Fatalf("Get: %+v", e)
	}
	// The registry keeps copies: a change of the caller does not change it.
	hosts[0], pii[0], e.Hosts[1], e.PII[1], e.Secrets[0] = "x.example", "traits.x", "y.example", "traits.y", "z"
	if e, _ := module.Get("keys.test_declared"); e.Hosts[0] != "api.example.com" || e.Hosts[1] != "*.gateway.example" ||
		e.PII[0] != "traits.name" || e.PII[1] != module.PIIPhone || e.Secrets[0] != "api_key" {
		t.Fatalf("the registry did not keep a copy: %+v", e)
	}

	// A module of an earlier core API version has no declarations.
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_undeclared", CoreAPI: module.CoreAPIv1_0, New: newDriver})
	if e, _ := module.Get("keys.test_undeclared"); e.Name != "" || e.Hosts != nil || e.PII != nil || e.Secrets != nil || e.HostMembers != nil {
		t.Fatalf("Get: %+v", e)
	}
}

// The registry keeps the members of the configuration schema with
// "x-oathid-host": true, in sequence. Core API 1.3 is necessary for them.
func TestHostMembers(t *testing.T) {
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_host_members", CoreAPI: module.CoreAPIv1_3, New: newDriver,
		ConfigSchema: []byte(`{"type": "object", "properties": {
			"url": {"type": "string", "x-oathid-host": true},
			"backup": {"type": "string", "x-oathid-host": true},
			"token": {"type": "string", "x-oathid-secret": true},
			"region": {"type": "string"}}}`)})
	e, ok := module.Get("keys.test_host_members")
	if !ok || !slices.Equal(e.HostMembers, []string{"backup", "url"}) || !slices.Equal(e.Secrets, []string{"token"}) {
		t.Fatalf("Get: %+v", e)
	}
	e.HostMembers[0] = "x"
	if e, _ := module.Get("keys.test_host_members"); e.HostMembers[0] != "backup" {
		t.Fatalf("the registry did not keep a copy: %+v", e)
	}
}

// Register stops the start of a binary with an incorrect declaration.
func TestDeclarationRefusals(t *testing.T) {
	info := func(f func(*module.Info[keys.Driver])) module.Info[keys.Driver] {
		i := module.Info[keys.Driver]{ID: "keys.test_refused", CoreAPI: module.CoreAPIv1_2, New: newDriver}
		f(&i)
		return i
	}
	schema := func(s string) func(*module.Info[keys.Driver]) {
		return func(i *module.Info[keys.Driver]) { i.ConfigSchema = []byte(s) }
	}
	for _, c := range []struct {
		name, want string
		info       module.Info[keys.Driver]
	}{
		{"hosts with core API 1.1", "need core API 1.2 or newer",
			info(func(i *module.Info[keys.Driver]) {
				i.CoreAPI, i.Hosts = module.CoreAPIv1_1, []string{"api.example.com"}
			})},
		{"PII with core API 1.1", "need core API 1.2 or newer",
			info(func(i *module.Info[keys.Driver]) { i.CoreAPI, i.PII = module.CoreAPIv1_1, []string{"traits.name"} })},
		{"name with core API 1.1", "need core API 1.2 or newer",
			info(func(i *module.Info[keys.Driver]) { i.CoreAPI, i.Name = module.CoreAPIv1_1, "Old" })},
		{"secret with core API 1.1", "need core API 1.2 or newer",
			info(func(i *module.Info[keys.Driver]) {
				i.CoreAPI, i.ConfigSchema = module.CoreAPIv1_1, []byte(`{"properties": {"t": {"type": "string", "x-oathid-secret": true}}}`)
			})},
		{"long name", "the name is not valid", info(func(i *module.Info[keys.Driver]) { i.Name = strings.Repeat("n", 101) })},
		{"control character in the name", "the name is not valid", info(func(i *module.Info[keys.Driver]) { i.Name = "a\nb" })},
		{"host with uppercase", "is not valid", info(func(i *module.Info[keys.Driver]) { i.Hosts = []string{"API.example.com"} })},
		{"host with a port", "is not valid", info(func(i *module.Info[keys.Driver]) { i.Hosts = []string{"api.example.com:443"} })},
		{"URL as a host", "is not valid", info(func(i *module.Info[keys.Driver]) { i.Hosts = []string{"https://api.example.com"} })},
		{"wildcard of a top-level domain", "is not valid", info(func(i *module.Info[keys.Driver]) { i.Hosts = []string{"*.com"} })},
		{"wildcard only", "is not valid", info(func(i *module.Info[keys.Driver]) { i.Hosts = []string{"*"} })},
		// A wildcard of numeric labels would match a range of IPv4 addresses.
		{"wildcard of numeric labels", "is not valid", info(func(i *module.Info[keys.Driver]) { i.Hosts = []string{"*.0.0.1"} })},
		{"IPv4 address not canonical", "is not valid", info(func(i *module.Info[keys.Driver]) { i.Hosts = []string{"127.1"} })},
		{"empty host", "is not valid", info(func(i *module.Info[keys.Driver]) { i.Hosts = []string{""} })},
		{"IPv6 address not canonical", "is not valid", info(func(i *module.Info[keys.Driver]) { i.Hosts = []string{"2001:DB8::1"} })},
		{"duplicate host", "two times", info(func(i *module.Info[keys.Driver]) { i.Hosts = []string{"a.example", "a.example"} })},
		{"PII field without a prefix", "is not valid", info(func(i *module.Info[keys.Driver]) { i.PII = []string{"email"} })},
		{"unknown identifier type", "is not valid", info(func(i *module.Info[keys.Driver]) { i.PII = []string{"identifiers.address"} })},
		{"nested trait", "is not valid", info(func(i *module.Info[keys.Driver]) { i.PII = []string{"traits.name.first"} })},
		{"all traits", "is not valid", info(func(i *module.Info[keys.Driver]) { i.PII = []string{"traits.*"} })},
		{"duplicate PII field", "two times", info(func(i *module.Info[keys.Driver]) { i.PII = []string{"traits.a", "traits.a"} })},
		{"secret marker false", "not true", info(schema(`{"properties": {"t": {"type": "string", "x-oathid-secret": false}}}`))},
		{"secret of type number", "is not \"string\"", info(schema(`{"properties": {"t": {"type": "number", "x-oathid-secret": true}}}`))},
		{"secret without a type", "is not \"string\"", info(schema(`{"properties": {"t": {"x-oathid-secret": true}}}`))},
		{"secret in a nested object", "only a member of the properties of the root schema",
			info(schema(`{"properties": {"o": {"type": "object", "properties": {"t": {"type": "string", "x-oathid-secret": true}}}}}`))},
		{"secret in an array", "only a member of the properties of the root schema",
			info(schema(`{"properties": {"a": {"type": "array", "items": {"type": "string", "x-oathid-secret": true}}}}`))},
		{"secret on the root schema", "only a member of the properties of the root schema",
			info(schema(`{"type": "object", "x-oathid-secret": true}`))},
		{"secret in $defs", "only a member of the properties of the root schema",
			info(schema(`{"$defs": {"t": {"type": "string", "x-oathid-secret": true}}}`))},
		{"secret in allOf", "only a member of the properties of the root schema",
			info(schema(`{"allOf": [{"properties": {"t": {"type": "string", "x-oathid-secret": true}}}]}`))},
		{"host with core API 1.2", "need core API 1.3 or newer",
			info(schema(`{"properties": {"u": {"type": "string", "x-oathid-host": true}}}`))},
		{"host marker false", "not true", info(func(i *module.Info[keys.Driver]) {
			i.CoreAPI, i.ConfigSchema = module.CoreAPIv1_3, []byte(`{"properties": {"u": {"type": "string", "x-oathid-host": false}}}`)
		})},
		{"host of type object", "is not \"string\"", info(func(i *module.Info[keys.Driver]) {
			i.CoreAPI, i.ConfigSchema = module.CoreAPIv1_3, []byte(`{"properties": {"u": {"type": "object", "x-oathid-host": true}}}`)
		})},
		{"host in a nested object", "only a member of the properties of the root schema", info(func(i *module.Info[keys.Driver]) {
			i.CoreAPI, i.ConfigSchema = module.CoreAPIv1_3,
				[]byte(`{"properties": {"o": {"type": "object", "properties": {"u": {"type": "string", "x-oathid-host": true}}}}}`)
		})},
		{"host in oneOf", "only a member of the properties of the root schema", info(func(i *module.Info[keys.Driver]) {
			i.CoreAPI, i.ConfigSchema = module.CoreAPIv1_3, []byte(`{"oneOf": [{"properties": {"u": {"type": "string", "x-oathid-host": true}}}]}`)
		})},
		{"secret and host on one member", "only one of them", info(func(i *module.Info[keys.Driver]) {
			i.CoreAPI, i.ConfigSchema = module.CoreAPIv1_3,
				[]byte(`{"properties": {"u": {"type": "string", "x-oathid-host": true, "x-oathid-secret": true}}}`)
		})},
	} {
		t.Run(c.name, func(t *testing.T) {
			expectPanic(t, c.want, func() { module.Register(module.KeyDriverV1, c.info) })
		})
	}

	// A member with the name of the marker, and the marker in data, are not markers.
	register(t, module.KeyDriverV1, info(schema(`{"properties": {"x-oathid-secret": {"type": "boolean"},
		"o": {"enum": [{"x-oathid-secret": true}]}}}`)))
	if e, _ := module.Get("keys.test_refused"); e.Secrets != nil {
		t.Fatalf("Secrets: %v", e.Secrets)
	}
}

func TestMatchHost(t *testing.T) {
	// A wildcard never matches an IP address, also if the registry did not do a check
	// of the host.
	for _, host := range []string{"1.0.0.1", "10.0.0.1"} {
		if module.MatchHost([]string{"*.0.0.1"}, host) {
			t.Errorf("the wildcard *.0.0.1 matches the IP address %s", host)
		}
	}
	hosts := []string{"api.example.com", "*.gateway.example", "192.0.2.10", "2001:db8::1"}
	for host, want := range map[string]bool{
		"api.example.com":     true,
		"API.Example.com":     true,
		"api.example.com.":    true,
		"example.com":         false,
		"x.api.example.com":   false,
		"api.example.com.x":   false,
		"eu.gateway.example":  true,
		"a.b.gateway.example": true,
		"gateway.example":     false,
		"xgateway.example":    false,
		"192.0.2.10":          true,
		"192.0.2.11":          false,
		"2001:db8::1":         true,
		"2001:DB8:0::1":       true,
		"":                    false,
	} {
		if got := module.MatchHost(hosts, host); got != want {
			t.Errorf("MatchHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// fakeCore records the entries of the accesses that it makes.
type fakeCore struct{ entries []module.Entry }

func (f *fakeCore) Access(e module.Entry) module.Access {
	f.entries = append(f.entries, e)
	return fakeAccess{id: e.ID}
}

type fakeAccess struct{ id string }

func (a fakeAccess) Secret(_ context.Context, tenantID, name string) (string, error) {
	return a.id + "/" + tenantID + "/" + name, nil
}

func (a fakeAccess) HTTPClient() *http.Client { return &http.Client{} }

func (a fakeAccess) PII(_ context.Context, tenantID, identityID, field string) (json.RawMessage, error) {
	return json.Marshal(a.id + "/" + tenantID + "/" + identityID + "/" + field)
}

func (a fakeAccess) TenantHTTPClient(context.Context, string) (*http.Client, error) {
	return &http.Client{}, nil
}

func (a fakeAccess) Dial(context.Context, string, string, string) (net.Conn, error) {
	return nil, errors.New(a.id + ": no network in the test")
}

// New gives the module an access for its own module ID, and the Context of the
// module has no Core. Thus the module cannot make the access of a different module.
func TestNewGivesAccessOfTheModule(t *testing.T) {
	var got module.Context
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_access", CoreAPI: module.CoreAPIv1_2,
		New: func(c module.Context) (keys.Driver, error) {
			got = c
			return testDriver{}, nil
		}})
	core := &fakeCore{}
	if _, err := module.New(module.KeyDriverV1, "keys.test_access", module.Context{Core: core}); err != nil {
		t.Fatal(err)
	}
	if len(core.entries) != 1 || core.entries[0].ID != "keys.test_access" {
		t.Fatalf("the core made the accesses %+v", core.entries)
	}
	if got.Core != nil {
		t.Fatal("the Context of the module has the Core")
	}
	ctx := context.Background()
	if v, err := got.Secret(ctx, "ten_1", "token"); err != nil || v != "keys.test_access/ten_1/token" {
		t.Fatalf("Secret: %q %v", v, err)
	}
	if v, err := got.PII(ctx, "ten_1", "idn_1", "traits.name"); err != nil || string(v) != `"keys.test_access/ten_1/idn_1/traits.name"` {
		t.Fatalf("PII: %s %v", v, err)
	}
	if c, err := got.TenantHTTPClient(ctx, "ten_1"); err != nil || c == nil {
		t.Fatalf("TenantHTTPClient: %v %v", c, err)
	}
	if _, err := got.Dial(ctx, "ten_1", "tcp", "192.0.2.1:2775"); err == nil || !strings.Contains(err.Error(), "keys.test_access") {
		t.Fatalf("Dial: %v", err)
	}
}

// A module without an access from the core gets ErrNoCore for each access, and its
// HTTP client sends no request.
func TestContextWithoutCore(t *testing.T) {
	var got module.Context
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_no_core", CoreAPI: module.CoreAPIv1_2,
		Hosts: []string{"127.0.0.1"},
		New: func(c module.Context) (keys.Driver, error) {
			got = c
			return testDriver{}, nil
		}})
	if _, err := module.New(module.KeyDriverV1, "keys.test_no_core", module.Context{}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := got.Secret(ctx, "ten_1", "token"); !errors.Is(err, module.ErrNoCore) {
		t.Fatalf("Secret: %v", err)
	}
	if _, err := got.PII(ctx, "ten_1", "idn_1", "traits.name"); !errors.Is(err, module.ErrNoCore) {
		t.Fatalf("PII: %v", err)
	}
	if c, err := got.TenantHTTPClient(ctx, "ten_1"); !errors.Is(err, module.ErrNoCore) || c != nil {
		t.Fatalf("TenantHTTPClient: %v %v", c, err)
	}
	if c, err := got.Dial(ctx, "ten_1", "tcp", "127.0.0.1:2775"); !errors.Is(err, module.ErrNoCore) || c != nil {
		t.Fatalf("Dial: %v %v", c, err)
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer srv.Close()
	if _, err := got.HTTPClient().Get(srv.URL); !errors.Is(err, module.ErrNoCore) {
		t.Fatalf("HTTPClient: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("the client sent a request")
	}
}
