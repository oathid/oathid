package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/storetest"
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
			// The clock of the cache does not move: a slow run does not make the
			// fallback tenant expire.
			at := time.Now()
			res.SetClock(func() time.Time { return at })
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
// tenant with a domain that the resolver does not look up: a domain that is not in
// the canonical form. The tenant with the domain is after the first page of the
// tenants.
func TestStartLogsInvalidDomain(t *testing.T) {
	e := newE2E(t)
	if _, err := e.s.Pool().Exec(context.Background(), `INSERT INTO tenants (id, slug, name, issuer, issuer_host, ui_url)
		SELECT 'tnt_page_' || lpad(g::text, 4, '0'), 'page-' || g, 'Page ' || g, 'https://id.example.net/t/page-' || g,
		'id.example.net', 'https://id.example.net/t/page-' || g FROM generate_series(1, 250) AS g`); err != nil {
		t.Fatal(err)
	}
	const last = "tnt_page_0250"
	logs := func() string {
		t.Helper()
		buf := &syncBuffer{}
		old := slog.Default()
		slog.SetDefault(slog.New(telemetry.NewLogHandler(buf, slog.LevelDebug)))
		defer slog.SetDefault(old)
		e.app.logTenantWarnings(context.Background())
		return buf.String()
	}
	const warning = "the domain of the tenant is not in the canonical form"
	if l := logs(); strings.Contains(l, warning) {
		t.Fatalf("a warning for a valid domain:\n%s", l)
	}
	for _, domain := range []string{"bad host:8000", "ID.Example.net", "id.example.net.:08443", "127.1"} {
		if _, err := e.s.Pool().Exec(context.Background(), `UPDATE tenants SET domain = $1, domain_host = 'page.example' WHERE id = 'tnt_page_0250'`, domain); err != nil {
			t.Fatal(err)
		}
		if l := logs(); !strings.Contains(l, warning) || !strings.Contains(l, `"tenant":"`+last) {
			t.Fatalf("no warning for the domain %q:\n%s", domain, l)
		}
	}
}

// TestPrefixStripLoadError: a load of the resolver fails. withPrefixStrip gives the
// problem, and the tenant middleware does not resolve again.
func TestPrefixStripLoadError(t *testing.T) {
	e := newE2EConfig(t, config.Config{Role: config.RoleAll})
	e.s.Close()
	req := httptest.NewRequest(http.MethodGet, "http://placeholder/t/unknown/.well-known/openid-configuration", nil)
	req.Host = "unknown.example"
	rec := httptest.NewRecorder()
	e.app.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || e.app.Tenants.Loads() != 1 {
		t.Fatalf("status %d, %d loads, want 500 and 1", rec.Code, e.app.Tenants.Loads())
	}
}

// TestRunUsesAPIListeners: Run starts the public and the admin listener with the
// header limit of listener.
func TestRunUsesAPIListeners(t *testing.T) {
	s := storetest.New(t)
	var name string
	if err := s.Pool().QueryRow(context.Background(), `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(storetest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	freeAddr := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().String()
	}
	cfg := config.Config{DatabaseURL: u.String(), Role: config.RoleAPI, Dev: true, PublicAddr: freeAddr(), AdminAddr: freeAddr()}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, BuildInfo{}) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	for _, addr := range []string{cfg.PublicAddr, cfg.AdminAddr} {
		var resp *http.Response
		deadline := time.Now().Add(30 * time.Second)
		for {
			req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/health/live", nil)
			req.Header.Set("X-Pad", strings.Repeat("a", 100<<10))
			resp, err = http.DefaultClient.Do(req)
			if err == nil || time.Now().After(deadline) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
			t.Fatalf("%s: headers of 100 KiB: status %d, want 431", addr, resp.StatusCode)
		}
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
