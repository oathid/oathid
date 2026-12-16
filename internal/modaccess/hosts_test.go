package modaccess_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/internal/modaccess"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/upstream"
	"github.com/oathid/oathid/module"
)

// The test modules with an endpoint in the configuration of the tenant:
//   - sms.test_host has the members url and relay with "x-oathid-host": true, and
//     declares the host declared.example.
//   - sms.test_host_other has the same members and no declared host.
const (
	hostModule      = "sms.test_host"
	hostOtherModule = "sms.test_host_other"
)

func init() {
	schema := json.RawMessage(`{"type": "object", "properties": {
		"url": {"type": "string", "x-oathid-host": true},
		"relay": {"type": "string", "x-oathid-host": true}}, "additionalProperties": false}`)
	for _, m := range []module.Info[sms.Sender]{
		{ID: hostModule, Hosts: []string{"declared.example"}},
		{ID: hostOtherModule},
	} {
		id := m.ID
		m.CoreAPI, m.ConfigSchema = module.CoreAPIv1_3, schema
		m.New = func(c module.Context) (sms.Sender, error) {
			contexts.Store(id, c)
			return nopSMS{}, nil
		}
		module.Register(module.SMSSenderV1, m)
	}
}

var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}

// contextWith makes the module with a core with the upstream configuration and
// returns the module.Context that the module got.
func (e *env) contextWith(id string, up upstream.Config) module.Context {
	e.t.Helper()
	core := modaccess.New(e.s, e.mk, modaccess.Upstream(up))
	if _, err := module.New(module.SMSSenderV1, id, module.Context{Core: core}); err != nil {
		e.t.Fatal(err)
	}
	c, _ := contexts.Load(id)
	return c.(module.Context)
}

// countingServer is an HTTP server that counts its requests. The path /redirect
// redirects to localhost.
func countingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if r.URL.Path == "/redirect" {
			u, _ := url.Parse(srv.URL)
			http.Redirect(w, r, "http://localhost:"+u.Port()+"/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func tenantClient(t *testing.T, c module.Context, tenantID string) *http.Client {
	t.Helper()
	cl, err := c.TenantHTTPClient(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

// The client of TenantHTTPClient lets the module call the host of its
// configuration for the tenant. It refuses the hosts of the configuration of a
// different tenant or of a different module, and it does not follow a redirect.
// The log of a refusal has the host, not the path or the query.
func TestTenantHTTPClientPermitsOnlyTheHostOfTheTenant(t *testing.T) {
	e := newEnv(t)
	logs := captureLogs(t)
	ctx := context.Background()
	srv, calls := countingServer(t)
	u, _ := url.Parse(srv.URL)
	e.tenant("ten_a", hostModule, `{"url": "`+srv.URL+`/send"}`)
	e.tenant("ten_b", hostModule, `{"url": "https://gateway-b.example/send"}`)
	e.tenant("ten_c", hostOtherModule, `{"url": "`+srv.URL+`"}`)
	up := upstream.Config{Policy: outbound.New(loopback), AllowHTTP: true}
	c := e.contextWith(hostModule, up)

	resp, err := tenantClient(t, c, "ten_a").Get(srv.URL + "/send")
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("the host of the tenant: %v %v", resp, err)
	}
	resp.Body.Close()
	resp, err = tenantClient(t, c, "ten_a").Get(srv.URL + "/redirect")
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("the redirect: %v %v", resp, err)
	}
	resp.Body.Close()
	for _, r := range []struct{ tenant, url string }{
		{"ten_a", "http://localhost:" + u.Port() + "/send?token=query-secret"}, // the same server, a different host
		{"ten_b", srv.URL + "/send"}, // the host of a different tenant
		{"ten_c", srv.URL + "/send"}, // the host of a different module
	} {
		if _, err := tenantClient(t, c, r.tenant).Get(r.url); !errors.Is(err, module.ErrNotPermitted) {
			t.Fatalf("%s %s: %v", r.tenant, r.url, err)
		}
	}
	if _, err := c.TenantHTTPClient(ctx, "ten_missing"); !errors.Is(err, module.ErrNotPermitted) {
		t.Fatalf("a tenant that does not exist: %v", err)
	}
	// The other module can call the host of its configuration for ten_c.
	resp, err = tenantClient(t, e.contextWith(hostOtherModule, up), "ten_c").Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if n := calls.Load(); n != 3 {
		t.Fatalf("the server got %d requests, want 3", n)
	}
	if !strings.Contains(logs.String(), "host=localhost") || !strings.Contains(logs.String(), "tenant=ten_b") ||
		strings.Contains(logs.String(), "query-secret") {
		t.Fatalf("logs: %s", logs)
	}
}

// The client and the dialer use the rules of the upstream connections:
//   - No loopback, link-local or private address, unless the operator configuration
//     lets OathID use the network.
//   - Outside the dev role, https only.
//
// The rules also apply to a declared host.
func TestTenantHostsUseTheUpstreamRules(t *testing.T) {
	e := newEnv(t)
	srv, calls := countingServer(t)
	e.tenant("ten_a", hostModule, `{"url": "`+srv.URL+`/send"}`)

	c := e.contextWith(hostModule, upstream.Config{AllowHTTP: true})
	if _, err := tenantClient(t, c, "ten_a").Get(srv.URL + "/send"); !errors.Is(err, outbound.ErrBlockedAddress) {
		t.Fatalf("a loopback address without an allowed network: %v", err)
	}
	c = e.contextWith(hostModule, upstream.Config{Policy: outbound.New(loopback)})
	if _, err := tenantClient(t, c, "ten_a").Get(srv.URL + "/send"); !errors.Is(err, upstream.ErrNotHTTPS) {
		t.Fatalf("http outside the dev role: %v", err)
	}
	// permModule declares 127.0.0.1 and has no host member.
	c = e.contextWith(permModule, upstream.Config{AllowHTTP: true})
	if _, err := tenantClient(t, c, "ten_a").Get(srv.URL); !errors.Is(err, outbound.ErrBlockedAddress) {
		t.Fatalf("a declared loopback address without an allowed network: %v", err)
	}
	c = e.contextWith(permModule, upstream.Config{Policy: outbound.New(loopback), AllowHTTP: true})
	resp, err := tenantClient(t, c, "ten_a").Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// A module without host members gets no client and no connection for a tenant
	// that does not exist.
	if _, err := c.TenantHTTPClient(context.Background(), "ten_missing"); !errors.Is(err, module.ErrNotPermitted) {
		t.Fatalf("a tenant that does not exist: %v", err)
	}
	if _, err := c.Dial(context.Background(), "ten_missing", "tcp", "127.0.0.1:1"); !errors.Is(err, module.ErrNotPermitted) {
		t.Fatalf("Dial for a tenant that does not exist: %v", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("the server got %d requests, want 1", n)
	}
}

// Dial connects only to the host of the configuration of the module for the
// tenant, and its dialer examines the address.
func TestDialPermitsOnlyTheHostOfTheTenant(t *testing.T) {
	e := newEnv(t)
	logs := captureLogs(t)
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	e.tenant("ten_a", hostModule, `{"relay": "`+ln.Addr().String()+`"}`)
	e.tenant("ten_b", hostModule, `{"relay": "smsc-b.example:2775"}`)
	c := e.contextWith(hostModule, upstream.Config{Policy: outbound.New(loopback)})

	conn, err := c.Dial(ctx, "ten_a", "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	for _, d := range []struct{ tenant, network, addr string }{
		{"ten_a", "tcp", net.JoinHostPort("localhost", strconv.Itoa(port))},
		{"ten_b", "tcp", ln.Addr().String()},
		{"ten_missing", "tcp", ln.Addr().String()},
	} {
		if _, err := c.Dial(ctx, d.tenant, d.network, d.addr); !errors.Is(err, module.ErrNotPermitted) {
			t.Fatalf("%s %s: %v", d.tenant, d.addr, err)
		}
	}
	if _, err := c.Dial(ctx, "ten_a", "unix", ln.Addr().String()); err == nil {
		t.Fatal("the network unix")
	}
	if _, err := c.Dial(ctx, "ten_a", "tcp", "127.0.0.1"); err == nil {
		t.Fatal("an address without a port")
	}
	c = e.contextWith(hostModule, upstream.Config{})
	if _, err := c.Dial(ctx, "ten_a", "tcp", ln.Addr().String()); !errors.Is(err, outbound.ErrBlockedAddress) {
		t.Fatalf("a loopback address without an allowed network: %v", err)
	}
	if n := accepted.Load(); n > 1 {
		t.Fatalf("the listener accepted %d connections, want 1", n)
	}
	if !strings.Contains(logs.String(), "an outbound connection of a module was refused") {
		t.Fatalf("logs: %s", logs)
	}
}
