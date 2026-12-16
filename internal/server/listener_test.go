package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/telemetry"
	"github.com/oathid/oathid/internal/tenant"
)

// TestListenerHeaderLimit: the listener refuses request headers that are larger than
// maxHeaderBytes, and it serves a request with smaller headers.
func TestListenerHeaderLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := listener("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	limits(t, "listener", srv)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	for _, c := range []struct {
		size int
		want int
	}{
		{32 << 10, http.StatusOK},
		{100 << 10, http.StatusRequestHeaderFieldsTooLarge},
	} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/", nil)
		req.Header.Set("X-Pad", strings.Repeat("a", c.size))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("headers of %d bytes: %v", c.size, err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Fatalf("headers of %d bytes: status %d, want %d", c.size, resp.StatusCode, c.want)
		}
	}
}

// limits does a check of the limits of a listener.
func limits(t *testing.T, name string, srv *http.Server) {
	t.Helper()
	if srv.MaxHeaderBytes != 64<<10 || srv.ReadHeaderTimeout != 10*time.Second || srv.IdleTimeout != 120*time.Second {
		t.Fatalf("%s: MaxHeaderBytes %d, ReadHeaderTimeout %s, IdleTimeout %s", name, srv.MaxHeaderBytes,
			srv.ReadHeaderTimeout, srv.IdleTimeout)
	}
}

// TestAPIListeners: Run starts the public and the admin listener, each with the
// limits of listener.
func TestAPIListeners(t *testing.T) {
	cfg := config.Config{Role: config.RoleAll, SeedDev: true, PublicAddr: "127.0.0.1:18000", AdminAddr: "127.0.0.1:18001"}
	e := newE2EConfig(t, cfg)
	ls := e.app.apiListeners()
	if len(ls) != 2 || ls[0].name != "public" || ls[1].name != "admin" ||
		ls[0].srv.Addr != cfg.PublicAddr || ls[1].srv.Addr != cfg.AdminAddr {
		t.Fatalf("listeners: %+v", ls)
	}
	for _, l := range ls {
		if l.srv.Handler == nil {
			t.Fatalf("%s: no handler", l.name)
		}
		limits(t, l.name, l.srv)
	}
}

// TestPublicHandlerLoads: a request for an unknown slug and host makes at most 2
// loads of the resolver, also when the set of misses is full. The same request
// again makes no load. With SeedDev, the dev tenant is the fallback tenant: its
// first load is not counted.
func TestPublicHandlerLoads(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  config.Config
	}{
		{"without a fallback tenant", config.Config{Role: config.RoleAll}},
		{"with the fallback tenant", config.Config{Role: config.RoleAll, SeedDev: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newE2EConfig(t, c.cfg)
			h, res := e.app.PublicHandler(), e.app.Tenants
			get := func(i int) {
				t.Helper()
				req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://placeholder/t/unknown-%d/.well-known/openid-configuration", i), nil)
				req.Host = fmt.Sprintf("x%d.unknown.example", i)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusNotFound {
					t.Fatalf("request %d: status %d, want 404", i, rec.Code)
				}
			}
			check := func(label string, i int) {
				t.Helper()
				before := res.Loads()
				get(i)
				if n := res.Loads() - before; n > 2 {
					t.Fatalf("%s: a new slug and host made %d loads, want 2 or fewer", label, n)
				}
				before = res.Loads()
				get(i)
				if n := res.Loads() - before; n != 0 {
					t.Fatalf("%s: the same request made %d loads, want 0", label, n)
				}
			}
			get(0)
			check("empty cache", 1)
			for i := 2; i <= 2048; i++ {
				get(i)
			}
			for i := 3000; i < 3100; i++ {
				check("full set", i)
			}
		})
	}
}

// TestStartLogsInvalidDomain: at the start, the server writes a warning for each
// tenant with a domain that the resolver does not look up.
func TestStartLogsInvalidDomain(t *testing.T) {
	e := newE2E(t)
	logs := func() string {
		t.Helper()
		buf := &syncBuffer{}
		old := slog.Default()
		slog.SetDefault(slog.New(telemetry.NewLogHandler(buf, slog.LevelDebug)))
		defer slog.SetDefault(old)
		e.app.logTenantWarnings(context.Background())
		return buf.String()
	}
	const warning = "the domain of the tenant is not a valid host"
	if l := logs(); strings.Contains(l, warning) {
		t.Fatalf("a warning for a valid domain:\n%s", l)
	}
	if _, err := e.s.Pool().Exec(context.Background(), `UPDATE tenants SET domain = 'bad host:8000' WHERE id = $1`, e.tn.ID); err != nil {
		t.Fatal(err)
	}
	if l := logs(); !strings.Contains(l, warning) || !strings.Contains(l, `"tenant":"`+e.tn.ID+`"`) {
		t.Fatalf("no warning for a domain that is not valid:\n%s", l)
	}
}

// TestPrefixStripNoTenant: withPrefixStrip marks a "/t/{slug}" request without a
// tenant. The tenant middleware then does not resolve it again.
func TestPrefixStripNoTenant(t *testing.T) {
	e := newE2EConfig(t, config.Config{Role: config.RoleAll})
	for _, c := range []struct {
		path string
		none bool
	}{
		{"/t/unknown/v1/flows", true},
		{"/v1/flows", false},
	} {
		var none bool
		h := withPrefixStrip(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { none = tenant.NoTenant(r.Context()) }), e.app.Tenants)
		req := httptest.NewRequest(http.MethodGet, "http://placeholder"+c.path, nil)
		req.Host = "unknown.example"
		h.ServeHTTP(httptest.NewRecorder(), req)
		if none != c.none {
			t.Fatalf("%s: no-tenant mark %v, want %v", c.path, none, c.none)
		}
	}
}
