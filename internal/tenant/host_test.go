package tenant_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/oathid/oathid/internal/device"
	"github.com/oathid/oathid/internal/hostname"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

// TestResolverHostRules: the resolver looks up the canonical form of the Host
// header. The domain of a tenant serves only that tenant, also on a different port.
// It does not serve the "/t/{slug}" path of a different tenant. A shared host and an
// unknown host serve the path. A Host header that is not a host name serves no
// tenant.
func TestResolverHostRules(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	km := keys.NewManager(s, storetest.MasterKey(t))
	domain := func(v string) *string { return &v }
	for _, ten := range []*store.Tenant{
		{Slug: "alpha", Name: "Alpha", Domain: domain("Alpha.Example.com."), Issuer: "https://alpha.example.com", UIURL: "https://alpha.example.com"},
		{Slug: "books", Name: "Books", Domain: domain("bücher.example"), Issuer: "https://xn--bcher-kva.example", UIURL: "https://xn--bcher-kva.example"},
		{Slug: "porta", Name: "Port", Domain: domain("porta.example.com:8443"), Issuer: "https://porta.example.com:8443", UIURL: "https://porta.example.com:8443"},
		{Slug: "shared", Name: "Shared", Issuer: "https://shared.example.com/t/shared", UIURL: "https://shared.example.com/t/shared"},
		// A tenant with a domain and its issuer on a different host.
		{Slug: "behind", Name: "Behind", Domain: domain("behind.internal:8443"), Issuer: "https://behind.example.com", UIURL: "https://behind.example.com"},
		// A tenant with a domain and its issuer path on its domain.
		{Slug: "own", Name: "Own", Domain: domain("own.example.com"), Issuer: "https://own.example.com/t/own", UIURL: "https://own.example.com/t/own"},
		{Slug: "six", Name: "Six", Domain: domain("[::1]:8000"), Issuer: "http://[::1]:8000", UIURL: "http://[::1]:8000"},
		{Slug: "sixb", Name: "Six B", Domain: domain("[::2]"), Issuer: "http://[::2]", UIURL: "http://[::2]"},
		// A tenant with a domain and its issuer path on a different host.
		{Slug: "proxied", Name: "Proxied", Domain: domain("proxied.internal:8080"), Issuer: "https://proxied.example.com/t/proxied",
			UIURL: "https://proxied.example.com/t/proxied"},
	} {
		if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, ten) }); err != nil {
			t.Fatal(err)
		}
	}
	res := tenant.NewResolver(s, "")
	cases := []struct{ host, path, slug, wantPath string }{
		{"alpha.example.com", "/v1/flows", "alpha", "/v1/flows"},
		{"ALPHA.EXAMPLE.COM.", "/v1/flows", "alpha", "/v1/flows"},
		{"bücher.example", "/v1/flows", "books", "/v1/flows"},
		{"XN--BCHER-KVA.EXAMPLE.", "/v1/flows", "books", "/v1/flows"},
		{"porta.example.com:8443", "/v1/flows", "porta", "/v1/flows"},
		{"porta.example.com:08443", "/v1/flows", "porta", "/v1/flows"},
		{"porta.example.com", "/v1/flows", "", "/v1/flows"},
		// A Host header with the default port of the scheme of the issuer.
		{"alpha.example.com:443", "/v1/flows", "alpha", "/v1/flows"},
		{"alpha.example.com:80", "/v1/flows", "", "/v1/flows"},
		{"[::2]:80", "/v1/flows", "sixb", "/v1/flows"},
		{"[::2]:443", "/v1/flows", "", "/v1/flows"},
		{"shared.example.com", "/t/shared/v1/flows", "shared", "/v1/flows"},
		{"unknown.example.com", "/t/shared/v1/flows", "shared", "/v1/flows"},
		// The domain of a tenant does not serve the path of a different tenant, also
		// on a different port.
		{"alpha.example.com", "/t/shared/v1/flows", "alpha", "/t/shared/v1/flows"},
		{"ALPHA.example.com.", "/t/shared/v1/flows", "alpha", "/t/shared/v1/flows"},
		{"porta.example.com", "/t/shared/v1/flows", "", "/t/shared/v1/flows"},
		{"porta.example.com:9999", "/t/shared/v1/flows", "", "/t/shared/v1/flows"},
		// The issuer host of a tenant with a domain does not serve the path of a
		// different tenant.
		{"behind.example.com", "/t/shared/v1/flows", "", "/t/shared/v1/flows"},
		// The tenant of the domain serves its own path.
		{"own.example.com", "/t/own/v1/flows", "own", "/v1/flows"},
		{"proxied.internal:8080", "/t/proxied/v1/flows", "proxied", "/v1/flows"},
		{"proxied.example.com", "/t/proxied/v1/flows", "proxied", "/v1/flows"},
		{"proxied.internal:8080", "/t/shared/v1/flows", "proxied", "/t/shared/v1/flows"},
		// The path of a tenant with a domain and an issuer without the "/t/{slug}"
		// prefix is not served.
		{"unknown.example.com", "/t/alpha/v1/flows", "", "/t/alpha/v1/flows"},
		// Each spelling of an IPv6 address is the same host.
		{"[0:0:0:0:0:0:0:1]:8000", "/v1/flows", "six", "/v1/flows"},
		{"[::1]:9000", "/t/shared/v1/flows", "", "/t/shared/v1/flows"},
		// A Host header that is not a host name serves no tenant, also not a path.
		{"bad host", "/v1/flows", "", "/v1/flows"},
		{"", "/t/shared/v1/flows", "", "/t/shared/v1/flows"},
		{"alpha.example.com:", "/t/shared/v1/flows", "", "/t/shared/v1/flows"},
		{":99999", "/t/shared/v1/flows", "", "/t/shared/v1/flows"},
		{"a..", "/t/shared/v1/flows", "", "/t/shared/v1/flows"},
		{"%61", "/t/shared/v1/flows", "", "/t/shared/v1/flows"},
		{"127.1", "/t/shared/v1/flows", "", "/t/shared/v1/flows"},
		{"0x7f.0.0.1", "/t/shared/v1/flows", "", "/t/shared/v1/flows"},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, c.path, nil)
		r.Host = c.host
		got, path, err := res.Resolve(r)
		if err != nil {
			t.Fatal(err)
		}
		slug := ""
		if got != nil {
			slug = got.Slug
		}
		if slug != c.slug || path != c.wantPath {
			t.Errorf("%s%s: tenant %q path %q, want %q %q", c.host, c.path, slug, path, c.slug, c.wantPath)
		}
	}
}

// TestCookieNameSuffix: a tenant on its domain keeps the cookie names without the
// slug. A tenant without a domain, or with the "/t/{slug}" prefix, gets the slug in
// the names: the resolver can serve it on a shared host.
func TestCookieNameSuffix(t *testing.T) {
	d := "alpha.example.com"
	for _, c := range []struct {
		t    *store.Tenant
		want string
	}{
		{&store.Tenant{Slug: "alpha", Domain: &d, Issuer: "https://alpha.example.com"}, "__Host-oathid_session"},
		{&store.Tenant{Slug: "alpha", Domain: &d, Issuer: "http://alpha.example.com"}, "oathid_session"},
		{&store.Tenant{Slug: "bravo", Issuer: "https://alpha.example.com/t/bravo"}, "__Host-oathid_session_bravo"},
		{&store.Tenant{Slug: "bravo", Issuer: "http://shared.example.com/t/bravo"}, "oathid_session_bravo"},
		{&store.Tenant{Slug: "charlie", Domain: &d, Issuer: "https://alpha.example.com/t/charlie"}, "__Host-oathid_session_charlie"},
		{&store.Tenant{Slug: "delta", Issuer: "https://delta.example.com"}, "__Host-oathid_session_delta"},
	} {
		if got := tenant.CookieName(c.t, session.CookieBase); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.t.Slug, c.t.Issuer, got, c.want)
		}
	}
}

// TestCookieNamesPerHost: the tenants that the resolver serves on one host do not
// share a cookie name. The domain of a tenant serves only that tenant. On a shared
// or an unknown host, each tenant has the slug in its names. This also applies to a
// tenant without a domain and without the "/t/{slug}" prefix. Cookies have the path "/" and no
// domain attribute, thus the name separates them. The cookies are the session, the
// flow and the device cookies.
func TestCookieNamesPerHost(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	km := keys.NewManager(s, storetest.MasterKey(t))
	domain := func(v string) *string { return &v }
	for _, ten := range []*store.Tenant{
		{Slug: "alpha", Name: "Alpha", Domain: domain("alpha.example.com"), Issuer: "https://alpha.example.com", UIURL: "https://alpha.example.com"},
		{Slug: "nopath", Name: "No path", Issuer: "https://shared.example.com", UIURL: "https://shared.example.com"},
		{Slug: "one", Name: "One", Issuer: "https://shared.example.com/t/one", UIURL: "https://shared.example.com/t/one"},
		{Slug: "two", Name: "Two", Issuer: "https://shared.example.com/t/two", UIURL: "https://shared.example.com/t/two"},
	} {
		if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, ten) }); err != nil {
			t.Fatal(err)
		}
	}
	res := tenant.NewResolver(s, "")
	served := map[string]map[string]*store.Tenant{} // canonical host -> slug -> tenant
	for _, host := range []string{"alpha.example.com", "alpha.example.com:8443", "shared.example.com", "unknown.example.com"} {
		for _, path := range []string{"/v1/flows", "/t/one/v1/flows", "/t/two/v1/flows", "/t/nopath/v1/flows"} {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.Host = host
			got, _, err := res.Resolve(r)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil {
				continue
			}
			h := hostname.Canonical(host)
			if served[h] == nil {
				served[h] = map[string]*store.Tenant{}
			}
			served[h][got.Slug] = got
		}
	}
	if _, ok := served["alpha.example.com"]["one"]; ok {
		t.Fatal("the host of alpha serves the path of a different tenant")
	}
	// Each expected host, also a host that serves no tenant.
	for host, want := range map[string]int{"alpha.example.com": 1, "shared.example.com": 3, "unknown.example.com": 3} {
		tenants := served[host]
		if len(tenants) != want {
			t.Fatalf("host %s serves %d tenants, want %d", host, len(tenants), want)
		}
		names := map[string]string{}
		for slug, ten := range tenants {
			for _, base := range []string{session.CookieBase, "oathid_flow", device.CookieBase} {
				name := tenant.CookieName(ten, base)
				if prev, ok := names[name]; ok && prev != slug {
					t.Fatalf("host %s: the tenants %s and %s have the cookie %s", host, prev, slug, name)
				}
				names[name] = slug
			}
		}
	}
}

// TestResolverFallbackHostRules: the fallback tenant (dev only) serves a host only if
// no different tenant with a domain has the host. A different port of the domain of
// a tenant, and the host of its issuer, do not serve the fallback tenant: the
// cookies of a browser on that host belong to that tenant.
func TestResolverFallbackHostRules(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	km := keys.NewManager(s, storetest.MasterKey(t))
	if err := tenant.SeedDev(ctx, s, km, ""); err != nil {
		t.Fatal(err)
	}
	domain := func(v string) *string { return &v }
	for _, ten := range []*store.Tenant{
		{Slug: "alpha", Name: "Alpha", Domain: domain("alpha.example.com"), Issuer: "http://alpha.example.com", UIURL: "http://alpha.example.com"},
		{Slug: "behind", Name: "Behind", Domain: domain("behind.internal:8443"), Issuer: "https://behind.example.com", UIURL: "https://behind.example.com"},
		{Slug: "pathco", Name: "PathCo", Issuer: "https://pathco.example.com/t/pathco", UIURL: "https://pathco.example.com/t/pathco"},
	} {
		if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, ten) }); err != nil {
			t.Fatal(err)
		}
	}
	res := tenant.NewResolver(s, tenant.DevSlug)
	for _, c := range []struct{ host, slug string }{
		{"alpha.example.com", "alpha"},
		{"alpha.example.com:9443", ""},
		{"behind.example.com", ""},
		{"behind.internal:8443", "behind"},
		{"behind.internal", ""},
		{"unknown.example.com", tenant.DevSlug},
		// A tenant without a domain does not own the host of its issuer.
		{"pathco.example.com", tenant.DevSlug},
		{"localhost:8000", tenant.DevSlug},
		{"localhost:9000", tenant.DevSlug},
		{"bad host", ""},
	} {
		r := httptest.NewRequest(http.MethodGet, "/v1/flows", nil)
		r.Host = c.host
		got, _, err := res.Resolve(r)
		if err != nil {
			t.Fatal(err)
		}
		slug := ""
		if got != nil {
			slug = got.Slug
		}
		if slug != c.slug {
			t.Errorf("%s: tenant %q, want %q", c.host, slug, c.slug)
		}
	}
}

// TestSeedDevHostRules: the dev seed writes through the store, thus the host rules
// apply. A tenant without a domain with its issuer on the host localhost stops the
// seed of the dev tenant, which has the domain localhost:8000.
func TestSeedDevHostRules(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	km := keys.NewManager(s, storetest.MasterKey(t))
	before := &store.Tenant{Slug: "before", Name: "Before", Issuer: "http://localhost:9000/t/before", UIURL: "http://localhost:9000/t/before"}
	if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, before) }); err != nil {
		t.Fatal(err)
	}
	var he *store.HostError
	if err := tenant.SeedDev(ctx, s, km, ""); !errors.As(err, &he) || he.Field != "domain" || he.Code != "taken" {
		t.Fatalf("seed: %v", err)
	}
}
