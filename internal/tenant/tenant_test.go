package tenant_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

func TestResolverAndCORS(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	km := keys.NewManager(s, storetest.MasterKey(t))
	if err := tenant.SeedDev(ctx, s, km, ""); err != nil {
		t.Fatal(err)
	}
	acme := &store.Tenant{Slug: "acme", Name: "Acme", Issuer: "https://id.example.net/t/acme", UIURL: "https://id.example.net/t/acme"}
	if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, acme) }); err != nil {
		t.Fatal(err)
	}

	var gotSlug, gotPath string
	h := tenant.NewResolver(s, "").Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSlug, gotPath = tenant.FromContext(r.Context()).Slug, r.URL.Path
	}))
	cases := []struct {
		host, path, slug, wantPath string
		status                     int
	}{
		{"localhost:8000", "/v1/flows", "dev", "/v1/flows", 200},
		{"id.example.net", "/t/acme/oauth2/jwks", "acme", "/oauth2/jwks", 200},
		{"unknown.example.net", "/v1/flows", "", "", 404},
	}
	for _, c := range cases {
		gotSlug, gotPath = "", ""
		r := httptest.NewRequest(http.MethodGet, c.path, nil)
		r.Host = c.host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.status || gotSlug != c.slug || gotPath != c.wantPath {
			t.Errorf("%s%s: status %d slug %q path %q", c.host, c.path, w.Code, gotSlug, gotPath)
		}
	}

	// The fallback slug gives the dev tenant for an unknown host.
	res := tenant.NewResolver(s, tenant.DevSlug)
	r := httptest.NewRequest(http.MethodGet, "/v1/flows", nil)
	r.Host = "127.0.0.1:8080"
	got, _, err := res.Resolve(r)
	if err != nil || got == nil || got.Slug != "dev" {
		t.Fatalf("fallback: %v %v", got, err)
	}

	// CORS: the sample app origin is allowed, a different origin is not.
	cors := res.Middleware(res.CORS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	for origin, allowed := range map[string]bool{"http://localhost:3001": true, "https://evil.example": false} {
		r := httptest.NewRequest(http.MethodOptions, "/oauth2/token", nil)
		r.Host = "localhost:8000"
		r.Header.Set("Origin", origin)
		r.Header.Set("Access-Control-Request-Method", "POST")
		w := httptest.NewRecorder()
		cors.ServeHTTP(w, r)
		if (w.Header().Get("Access-Control-Allow-Origin") == origin) != allowed {
			t.Errorf("origin %s: allow-origin %q", origin, w.Header().Get("Access-Control-Allow-Origin"))
		}
	}
	if tenant.CookieName(got, "oathid_session") != "oathid_session" || tenant.CookieName(acme, "oathid_session") != "__Host-oathid_session_acme" {
		t.Error("cookie names")
	}
}
