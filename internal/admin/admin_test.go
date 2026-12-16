package admin_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/admin"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

type harness struct {
	t       *testing.T
	s       *store.Store
	h       http.Handler
	km      *keys.Manager
	owner   string
	ownerID string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWith(t, func(*admin.Deps) {})
}

// newHarnessWith makes a harness. edit changes the dependencies of the Admin API.
func newHarnessWith(t *testing.T, edit func(*admin.Deps)) *harness {
	t.Helper()
	return newHarnessOn(t, storetest.New(t), edit)
}

// newHarnessOn makes a harness on the store s, which must have all migrations. edit
// changes the dependencies of the Admin API.
func newHarnessOn(t *testing.T, s *store.Store, edit func(*admin.Deps)) *harness {
	t.Helper()
	km := keys.NewManager(s, storetest.MasterKey(t))
	d := admin.Deps{
		Store: s, Keys: km, Tenants: tenant.NewResolver(s, ""), Sessions: session.New(s), Risk: risk.New(s),
	}
	edit(&d)
	api := admin.New(d)
	r := chi.NewRouter()
	r.Use(httpx.Trace)
	r.NotFound(httpx.NotFound)
	r.Route("/admin/v1", func(r chi.Router) { api.Routes(r) })
	h := &harness{t: t, s: s, h: r, km: km}
	h.owner, h.ownerID = h.key(admin.RoleOwner, nil)
	return h
}

// allTenants is the list of tenants of a key with access to all tenants.
var allTenants = []string{"*"}

// key makes an API key in the store and returns the key and its ID. The tenants
// allTenants give the key access to all tenants, as the value ["*"] of the Admin
// API does. A key of a role other than owner must have tenants: the constraint
// api_keys_tenant_scope refuses an empty list.
func (h *harness) key(role string, tenants []string) (string, string) {
	h.t.Helper()
	raw := "oak_" + id.Secret(32)
	k := &store.APIKey{ID: id.New(id.APIKey), Name: role, Role: role, TenantIDs: tenants, KeyHash: id.Hash(raw)}
	if slices.Equal(tenants, allTenants) {
		k.TenantIDs, k.AllTenants = nil, true
	}
	if err := h.s.Q().CreateAPIKey(context.Background(), k); err != nil {
		h.t.Fatal(err)
	}
	return raw, k.ID
}

type resp struct {
	status int
	header http.Header
	body   []byte
}

func (r resp) decode(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %s: %v", r.body, err)
	}
}

func (r resp) m(t *testing.T) map[string]any {
	t.Helper()
	var v map[string]any
	r.decode(t, &v)
	return v
}

func (h *harness) do(method, path, key string, body any, headers ...string) resp {
	h.t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		data, err := json.Marshal(b)
		if err != nil {
			h.t.Fatal(err)
		}
		rd = bytes.NewReader(data)
	}
	req := httptest.NewRequest(method, "/admin/v1"+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	return resp{status: rec.Code, header: rec.Header(), body: rec.Body.Bytes()}
}

func (h *harness) expect(r resp, status int, code string) {
	h.t.Helper()
	if r.status != status {
		h.t.Fatalf("status %d, want %d: %s", r.status, status, r.body)
	}
	if code != "" {
		var p httpx.Problem
		r.decode(h.t, &p)
		if p.Code != code {
			h.t.Fatalf("code %q, want %q: %s", p.Code, code, r.body)
		}
	}
}

func (h *harness) tenant(slug string) string {
	h.t.Helper()
	r := h.do("POST", "/tenants", h.owner, map[string]any{"slug": slug, "name": "Tenant " + slug, "domain": slug + ".example.com"})
	h.expect(r, 201, "")
	return r.m(h.t)["id"].(string)
}

func TestUnauthenticated(t *testing.T) {
	h := newHarness(t)
	for _, k := range []string{"", "oak_unknown", "not-a-key"} {
		r := h.do("GET", "/tenants", k, nil)
		h.expect(r, 401, "unauthenticated")
		if r.header.Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("WWW-Authenticate %q", r.header.Get("WWW-Authenticate"))
		}
	}
	// A revoked key stops.
	raw, kid := h.key(admin.RoleAuditor, allTenants)
	h.expect(h.do("GET", "/tenants", raw, nil), 200, "")
	h.expect(h.do("DELETE", "/api-keys/"+kid, h.owner, nil), 204, "")
	h.expect(h.do("GET", "/tenants", raw, nil), 401, "unauthenticated")
}

func TestTenantsAndRoles(t *testing.T) {
	h := newHarness(t)
	t1 := h.tenant("acme")
	t2 := h.tenant("globex")

	// The tenant response.
	r := h.do("GET", "/tenants/"+t1, h.owner, nil)
	h.expect(r, 200, "")
	if r.header.Get("ETag") != `"v1"` {
		t.Fatalf("ETag %q", r.header.Get("ETag"))
	}
	tn := r.m(t)
	if tn["issuer"] != "https://acme.example.com" || tn["ui_url"] != "https://acme.example.com" {
		t.Fatalf("tenant %v", tn)
	}
	if tn["settings"].(map[string]any)["access_token_ttl_seconds"].(float64) != 900 {
		t.Fatalf("settings %v", tn["settings"])
	}

	// Validation: no issuer and no domain.
	r = h.do("POST", "/tenants", h.owner, map[string]any{"slug": "nodomain", "name": "X"})
	h.expect(r, 400, "validation_failed")
	var p httpx.Problem
	r.decode(t, &p)
	if len(p.Errors) != 1 || p.Errors[0].Pointer != "/issuer" || p.Errors[0].Code != "required" {
		t.Fatalf("errors %+v", p.Errors)
	}
	// A tenant without a domain needs an issuer with /t/{slug}.
	h.expect(h.do("POST", "/tenants", h.owner, map[string]any{"slug": "pathy", "name": "X", "issuer": "http://localhost:8000"}), 400, "validation_failed")
	h.expect(h.do("POST", "/tenants", h.owner, map[string]any{"slug": "pathy", "name": "X", "issuer": "http://localhost:8000/t/pathy"}), 201, "")
	// A duplicate slug.
	h.expect(h.do("POST", "/tenants", h.owner, map[string]any{"slug": "acme", "name": "X", "domain": "other.example.com"}), 409, "conflict")

	// The list.
	var list struct {
		Data       []map[string]any `json:"data"`
		NextCursor *string          `json:"next_cursor"`
	}
	h.do("GET", "/tenants", h.owner, nil).decode(t, &list)
	if len(list.Data) != 3 || list.NextCursor != nil {
		t.Fatalf("list %+v", list)
	}
	// Pagination.
	h.do("GET", "/tenants?limit=2", h.owner, nil).decode(t, &list)
	if len(list.Data) != 2 || list.NextCursor == nil {
		t.Fatalf("page 1 %+v", list)
	}
	h.do("GET", "/tenants?limit=2&cursor="+*list.NextCursor, h.owner, nil).decode(t, &list)
	if len(list.Data) != 1 || list.NextCursor != nil {
		t.Fatalf("page 2 %+v", list)
	}
	h.expect(h.do("GET", "/tenants?limit=0", h.owner, nil), 400, "validation_failed")
	h.expect(h.do("GET", "/tenants?limit=201", h.owner, nil), 400, "validation_failed")

	// A tenant admin of t1 sees only t1.
	ta, _ := h.key(admin.RoleTenantAdmin, []string{t1})
	h.do("GET", "/tenants", ta, nil).decode(t, &list)
	if len(list.Data) != 1 || list.Data[0]["id"] != t1 {
		t.Fatalf("tenant admin list %+v", list)
	}
	h.expect(h.do("GET", "/tenants/"+t2, ta, nil), 404, "not_found")
	h.expect(h.do("GET", "/tenants/"+t2+"/clients", ta, nil), 404, "not_found")
	h.expect(h.do("GET", "/tenants/ten_nothere", h.owner, nil), 404, "not_found")
	// A tenant admin cannot create or delete tenants, nor use API keys.
	h.expect(h.do("POST", "/tenants", ta, map[string]any{"slug": "nope", "name": "X", "domain": "nope.example.com"}), 403, "forbidden")
	h.expect(h.do("DELETE", "/tenants/"+t1, ta, nil), 403, "forbidden")
	h.expect(h.do("GET", "/api-keys", ta, nil), 403, "forbidden")
	// A tenant admin can change its tenant.
	r = h.do("PATCH", "/tenants/"+t1, ta, map[string]any{"name": "Acme Inc"}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if r.m(t)["name"] != "Acme Inc" || r.header.Get("ETag") != `"v2"` {
		t.Fatalf("patch %s", r.body)
	}

	// An auditor cannot write.
	au, _ := h.key(admin.RoleAuditor, allTenants)
	h.expect(h.do("GET", "/tenants/"+t1+"/clients", au, nil), 200, "")
	h.expect(h.do("POST", "/tenants/"+t1+"/clients", au, map[string]any{"name": "x", "token_endpoint_auth_method": "none"}), 403, "forbidden")
	h.expect(h.do("PATCH", "/tenants/"+t1, au, map[string]any{"name": "x"}, "If-Match", `"v2"`), 403, "forbidden")
	h.expect(h.do("GET", "/api-keys", au, nil), 403, "forbidden")

	// A support agent reads identities, not clients.
	sa, _ := h.key(admin.RoleSupportAgent, allTenants)
	h.expect(h.do("GET", "/tenants/"+t1+"/identities", sa, nil), 200, "")
	h.expect(h.do("GET", "/tenants/"+t1+"/audit-events", sa, nil), 200, "")
	h.expect(h.do("GET", "/tenants/"+t1+"/clients", sa, nil), 403, "forbidden")
	h.expect(h.do("POST", "/tenants/"+t1+"/identities", sa, map[string]any{"traits": map[string]any{"email": "a@example.com"}}), 403, "forbidden")

	// The owner deletes a tenant.
	h.expect(h.do("DELETE", "/tenants/"+t2, h.owner, nil), 204, "")
	h.expect(h.do("GET", "/tenants/"+t2, h.owner, nil), 404, "not_found")
}

func TestTenantSettingsHooks(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("hooks")
	// A new hook without a secret is not accepted: the secret is write-only.
	r := h.do("PATCH", "/tenants/"+tid, h.owner, map[string]any{
		"settings": map[string]any{
			"hooks": map[string]any{"before_token": map[string]any{"url": "https://hooks.example.com/t"}},
		},
	}, "If-Match", `"v1"`)
	h.expect(r, 400, "validation_failed")
	if !strings.Contains(string(r.body), "/settings/hooks/before_token/secret") {
		t.Fatalf("errors %s", r.body)
	}
	given := "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	r = h.do("PATCH", "/tenants/"+tid, h.owner, map[string]any{
		"settings": map[string]any{
			"access_token_ttl_seconds": 600,
			"hooks":                    map[string]any{"before_token": map[string]any{"url": "https://hooks.example.com/t", "secret": given}},
		},
	}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if strings.Contains(string(r.body), "secret") {
		t.Fatalf("the response shows a hook secret: %s", r.body)
	}
	tn, err := h.s.Q().GetTenant(context.Background(), tid)
	if err != nil {
		t.Fatal(err)
	}
	if tn.Settings.AccessTokenTTLSeconds != 600 || tn.Settings.Hooks.BeforeToken == nil ||
		tn.Settings.Hooks.BeforeToken.Secret != given {
		t.Fatalf("settings %+v", tn.Settings)
	}
	secret := tn.Settings.Hooks.BeforeToken.Secret
	// A merge patch keeps the other fields and the secret.
	r = h.do("PATCH", "/tenants/"+tid, h.owner, `{"settings":{"hooks":{"before_token":{"timeout_ms":500}}}}`, "If-Match", `"v2"`)
	h.expect(r, 200, "")
	tn, _ = h.s.Q().GetTenant(context.Background(), tid)
	if tn.Settings.Hooks.BeforeToken.Secret != secret || tn.Settings.Hooks.BeforeToken.TimeoutMS != 500 ||
		tn.Settings.AccessTokenTTLSeconds != 600 {
		t.Fatalf("settings after merge %+v", tn.Settings.Hooks.BeforeToken)
	}
	// null removes the hook.
	h.expect(h.do("PATCH", "/tenants/"+tid, h.owner, `{"settings":{"hooks":{"before_token":null}}}`, "If-Match", `"v3"`), 200, "")
	tn, _ = h.s.Q().GetTenant(context.Background(), tid)
	if tn.Settings.Hooks.BeforeToken != nil {
		t.Fatal("the hook is not removed")
	}
	// Validation of the settings.
	r = h.do("PATCH", "/tenants/"+tid, h.owner, `{"settings":{"session_ttl_seconds":10}}`, "If-Match", `"v4"`)
	h.expect(r, 400, "validation_failed")
	if !strings.Contains(string(r.body), "/settings/session_ttl_seconds") {
		t.Fatalf("errors %s", r.body)
	}
}

func TestTenantSettingsLocales(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("locales")
	// The defaults.
	r := h.do("GET", "/tenants/"+tid, h.owner, nil)
	h.expect(r, 200, "")
	var tn struct {
		Settings struct {
			DefaultLocale string   `json:"default_locale"`
			Locales       []string `json:"locales"`
		} `json:"settings"`
	}
	r.decode(t, &tn)
	if tn.Settings.DefaultLocale != "en" || strings.Join(tn.Settings.Locales, ",") != "en,fr,de" {
		t.Fatalf("default settings %+v", tn.Settings)
	}
	// Settings that are not valid.
	for _, c := range []struct {
		body, pointer string
	}{
		{`{"settings":{"default_locale":"not a tag"}}`, "/settings/default_locale"},
		{`{"settings":{"default_locale":"` + strings.Repeat("a", 36) + `"}}`, "/settings/default_locale"},
		{`{"settings":{"locales":["en","!!"]}}`, "/settings/locales/1"},
		{`{"settings":{"locales":["und"]}}`, "/settings/locales/0"},
		{`{"settings":{"locales":[""]}}`, "/settings/locales/0"},
		{`{"settings":{"default_locale":"de","locales":["en","fr"]}}`, "/settings/default_locale"},
	} {
		r = h.do("PATCH", "/tenants/"+tid, h.owner, c.body, "If-Match", `"v1"`)
		h.expect(r, 400, "validation_failed")
		var p httpx.Problem
		r.decode(t, &p)
		if len(p.Errors) != 1 || p.Errors[0].Pointer != c.pointer {
			t.Fatalf("%s: errors %s", c.body, r.body)
		}
	}
	// Valid settings round-trip, in canonical form and without duplicates.
	r = h.do("PATCH", "/tenants/"+tid, h.owner, `{"settings":{"default_locale":"fr-ca","locales":["fr-CA","en","EN","de-DE"]}}`, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	r.decode(t, &tn)
	if tn.Settings.DefaultLocale != "fr-CA" || strings.Join(tn.Settings.Locales, ",") != "fr-CA,en,de-DE" {
		t.Fatalf("settings %+v", tn.Settings)
	}
	r = h.do("GET", "/tenants/"+tid, h.owner, nil)
	h.expect(r, 200, "")
	r.decode(t, &tn)
	if tn.Settings.DefaultLocale != "fr-CA" || strings.Join(tn.Settings.Locales, ",") != "fr-CA,en,de-DE" {
		t.Fatalf("settings after GET %+v", tn.Settings)
	}
	st, err := h.s.Q().GetTenant(context.Background(), tid)
	if err != nil {
		t.Fatal(err)
	}
	if st.Settings.DefaultLocale != "fr-CA" || strings.Join(st.Settings.Locales, ",") != "fr-CA,en,de-DE" {
		t.Fatalf("stored settings %+v", st.Settings)
	}
	// A merge patch keeps the locales. null removes them.
	h.expect(h.do("PATCH", "/tenants/"+tid, h.owner, `{"settings":{"email_from":"Acme <id@acme.example>"}}`, "If-Match", `"v2"`), 200, "")
	st, _ = h.s.Q().GetTenant(context.Background(), tid)
	if st.Settings.DefaultLocale != "fr-CA" || len(st.Settings.Locales) != 3 {
		t.Fatalf("settings after merge %+v", st.Settings)
	}
	r = h.do("PATCH", "/tenants/"+tid, h.owner, `{"settings":{"default_locale":null,"locales":null}}`, "If-Match", `"v3"`)
	h.expect(r, 200, "")
	r.decode(t, &tn)
	if tn.Settings.DefaultLocale != "en" || strings.Join(tn.Settings.Locales, ",") != "en,fr,de" {
		t.Fatalf("settings after null %+v", tn.Settings)
	}
	// A default locale without locales is valid.
	h.expect(h.do("PATCH", "/tenants/"+tid, h.owner, `{"settings":{"default_locale":"de"}}`, "If-Match", `"v4"`), 200, "")
}

func TestClients(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("clients")
	base := "/tenants/" + tid + "/clients"

	r := h.do("POST", base, h.owner, map[string]any{
		"name": "Backend", "token_endpoint_auth_method": "client_secret_basic", "first_party": true,
		"redirect_uris": []string{"https://app.example.com/cb"}, "grant_types": []string{"authorization_code", "client_credentials"},
	})
	h.expect(r, 201, "")
	c := r.m(t)
	secret, _ := c["client_secret"].(string)
	if !strings.HasPrefix(secret, "cs_") || c["type"] != "confidential" || r.header.Get("ETag") != `"v1"` {
		t.Fatalf("client %v", c)
	}
	if c["scopes"].([]any)[0] != "openid" || c["id_token_signed_response_alg"] != "RS256" {
		t.Fatalf("defaults %v", c)
	}
	cid := c["id"].(string)
	stored, err := h.s.Q().GetClient(context.Background(), tid, cid)
	if err != nil || stored.SecretHash == nil || *stored.SecretHash != id.HashString(secret) {
		t.Fatalf("stored secret %+v %v", stored, err)
	}
	// The secret does not show again.
	r = h.do("GET", base+"/"+cid, h.owner, nil)
	h.expect(r, 200, "")
	if _, ok := r.m(t)["client_secret"]; ok {
		t.Fatal("GET shows the secret")
	}
	// Rotate.
	r = h.do("POST", base+"/"+cid+"/rotate-secret", h.owner, nil)
	h.expect(r, 200, "")
	secret2 := r.m(t)["client_secret"].(string)
	if secret2 == secret || !strings.HasPrefix(secret2, "cs_") {
		t.Fatal("the secret did not change")
	}
	stored, _ = h.s.Q().GetClient(context.Background(), tid, cid)
	if *stored.SecretHash != id.HashString(secret2) {
		t.Fatal("the stored hash is not the hash of the new secret")
	}

	// A public client with a fixed ID.
	r = h.do("POST", base, h.owner, map[string]any{"id": "cli_spa", "name": "SPA", "token_endpoint_auth_method": "none", "first_party": true,
		"redirect_uris": []string{"http://localhost:3000/cb"}, "allowed_origins": []string{"http://localhost:3000"}})
	h.expect(r, 201, "")
	if r.m(t)["type"] != "public" {
		t.Fatalf("public client %s", r.body)
	}
	h.expect(h.do("POST", base+"/cli_spa/rotate-secret", h.owner, nil), 409, "conflict")
	h.expect(h.do("POST", base, h.owner, map[string]any{"id": "cli_spa", "name": "SPA", "token_endpoint_auth_method": "none", "first_party": true}), 409, "conflict")
	// A client without the first-party flag can have the authorization_code grant:
	// it gets the codes of a person after the consent of the person.
	r = h.do("POST", base, h.owner, map[string]any{"name": "Third party", "token_endpoint_auth_method": "none",
		"redirect_uris": []string{"https://other.example.com/cb"}})
	h.expect(r, 201, "")
	if tp := r.m(t); tp["first_party"] != false || tp["consent_policy_version"] != "1" {
		t.Fatalf("third-party client %s", r.body)
	}
	h.expect(h.do("POST", base, h.owner, map[string]any{"name": "Machine", "token_endpoint_auth_method": "client_secret_basic",
		"grant_types": []string{"client_credentials"}}), 201, "")

	// Validation.
	r = h.do("POST", base, h.owner, map[string]any{"name": "Bad", "token_endpoint_auth_method": "none",
		"grant_types": []string{"client_credentials"}, "redirect_uris": []string{"https://x.example.com/cb#frag", "relative/path"}})
	h.expect(r, 400, "validation_failed")
	for _, ptr := range []string{"/grant_types/0", "/redirect_uris/0", "/redirect_uris/1"} {
		if !strings.Contains(string(r.body), `"`+ptr+`"`) {
			t.Fatalf("no error for %s: %s", ptr, r.body)
		}
	}
	h.expect(h.do("POST", base, h.owner, map[string]any{"name": "JWT", "token_endpoint_auth_method": "private_key_jwt"}), 400, "validation_failed")
	h.expect(h.do("POST", base, h.owner, map[string]any{"name": 5, "token_endpoint_auth_method": "none"}), 400, "validation_failed")

	// PATCH with a merge patch.
	r = h.do("PATCH", base+"/cli_spa", h.owner, map[string]any{"first_party": true, "theme_id": nil}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	pc := r.m(t)
	if pc["first_party"] != true || pc["name"] != "SPA" || len(pc["redirect_uris"].([]any)) != 1 {
		t.Fatalf("patched client %v", pc)
	}
	h.expect(h.do("DELETE", base+"/cli_spa", h.owner, nil), 204, "")
	h.expect(h.do("GET", base+"/cli_spa", h.owner, nil), 404, "not_found")
}

// TestClientSigningAlgorithm: id_token_signed_response_alg accepts RS256 and ES256.
// RS256 is the default. The Admin API refuses other values.
func TestClientSigningAlgorithm(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("algs")
	base := "/tenants/" + tid + "/clients"
	machine := func(extra map[string]any) map[string]any {
		b := map[string]any{"name": "Machine", "token_endpoint_auth_method": "client_secret_basic",
			"grant_types": []string{"client_credentials"}}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	r := h.do("POST", base, h.owner, machine(nil))
	h.expect(r, 201, "")
	c := r.m(t)
	if c["id_token_signed_response_alg"] != "RS256" {
		t.Fatalf("default %v", c)
	}
	cid := c["id"].(string)
	r = h.do("POST", base, h.owner, machine(map[string]any{"id_token_signed_response_alg": "ES256"}))
	h.expect(r, 201, "")
	if got := r.m(t)["id_token_signed_response_alg"]; got != "ES256" {
		t.Fatalf("created with ES256: %v", got)
	}
	stored, err := h.s.Q().GetClient(context.Background(), tid, cid)
	if err != nil || stored.IDTokenAlg != "RS256" {
		t.Fatalf("stored %+v %v", stored, err)
	}
	// A merge patch changes the algorithm, and a GET shows it.
	r = h.do("PATCH", base+"/"+cid, h.owner, map[string]any{"id_token_signed_response_alg": "ES256"}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	r = h.do("GET", base+"/"+cid, h.owner, nil)
	h.expect(r, 200, "")
	if got := r.m(t)["id_token_signed_response_alg"]; got != "ES256" {
		t.Fatalf("after patch: %v", got)
	}
	for _, alg := range []string{"HS256", "none", "ES384", "RS512", "PS256", "EdDSA", "es256", "rs256", " ES256"} {
		r = h.do("POST", base, h.owner, machine(map[string]any{"id_token_signed_response_alg": alg}))
		h.expect(r, 400, "validation_failed")
		var p httpx.Problem
		r.decode(t, &p)
		if len(p.Errors) != 1 || p.Errors[0].Pointer != "/id_token_signed_response_alg" || p.Errors[0].Code != "invalid_enum" {
			t.Fatalf("%q: errors %s", alg, r.body)
		}
		r = h.do("PATCH", base+"/"+cid, h.owner, map[string]any{"id_token_signed_response_alg": alg}, "If-Match", `"v2"`)
		h.expect(r, 400, "validation_failed")
	}
	stored, _ = h.s.Q().GetClient(context.Background(), tid, cid)
	if stored.IDTokenAlg != "ES256" {
		t.Fatalf("stored after refused patches: %q", stored.IDTokenAlg)
	}
}

func TestIdentities(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tid := h.tenant("ids")
	base := "/tenants/" + tid + "/identities"

	r := h.do("POST", base, h.owner, map[string]any{"traits": map[string]any{"email": "Ada@Example.com", "name": "Ada"}})
	h.expect(r, 201, "")
	if r.header.Get("ETag") != `"v1"` {
		t.Fatalf("ETag %q", r.header.Get("ETag"))
	}
	var ident struct {
		ID          string           `json:"id"`
		State       string           `json:"state"`
		Identifiers []map[string]any `json:"identifiers"`
		Lock        map[string]any   `json:"lock"`
		Traits      map[string]any   `json:"traits"`
	}
	r.decode(t, &ident)
	if ident.State != "active" || len(ident.Identifiers) != 1 || ident.Identifiers[0]["value"] != "ada@example.com" || ident.Lock != nil {
		t.Fatalf("identity %s", r.body)
	}
	iid := ident.ID

	h.expect(h.do("POST", base, h.owner, map[string]any{"traits": map[string]any{"email": "ada@example.com"}}), 409, "identifier_taken")
	h.expect(h.do("POST", base, h.owner, map[string]any{"traits": map[string]any{"name": "No email"}}), 400, "validation_failed")
	h.expect(h.do("POST", base, h.owner, map[string]any{}), 400, "validation_failed")
	h.expect(h.do("POST", base, h.owner, map[string]any{"traits": map[string]any{"email": "b@example.com"}, "schema_id": "sch_none"}), 400, "validation_failed")

	// List with the identifier filter.
	h.expect(h.do("POST", base, h.owner, map[string]any{"traits": map[string]any{"email": "bob@example.com"}}), 201, "")
	var list struct {
		Data       []map[string]any `json:"data"`
		NextCursor *string          `json:"next_cursor"`
	}
	h.do("GET", base+"?identifier=%20ADA@example.COM", h.owner, nil).decode(t, &list)
	if len(list.Data) != 1 || list.Data[0]["id"] != iid {
		t.Fatalf("filter %+v", list)
	}
	h.do("GET", base+"?identifier=nobody@example.com", h.owner, nil).decode(t, &list)
	if len(list.Data) != 0 {
		t.Fatalf("filter for an unknown identifier %+v", list)
	}
	h.do("GET", base+"?limit=1", h.owner, nil).decode(t, &list)
	if len(list.Data) != 1 || list.NextCursor == nil {
		t.Fatalf("page 1 %+v", list)
	}
	h.do("GET", base+"?limit=1&cursor="+*list.NextCursor, h.owner, nil).decode(t, &list)
	if len(list.Data) != 1 || list.NextCursor != nil {
		t.Fatalf("page 2 %+v", list)
	}

	// PATCH: If-Match is required and must be current.
	patch := map[string]any{"traits": map[string]any{"email": "ada@example.com", "name": "Ada L."}}
	h.expect(h.do("PATCH", base+"/"+iid, h.owner, patch), 428, "precondition_required")
	h.expect(h.do("PATCH", base+"/"+iid, h.owner, patch, "If-Match", `"v7"`), 412, "precondition_failed")
	r = h.do("PATCH", base+"/"+iid, h.owner, patch, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if r.header.Get("ETag") != `"v2"` || r.m(t)["traits"].(map[string]any)["name"] != "Ada L." {
		t.Fatalf("patch %s %v", r.body, r.header)
	}
	h.expect(h.do("PATCH", base+"/"+iid, h.owner, patch, "If-Match", `"v1"`), 412, "precondition_failed")

	// Disable: the sessions are revoked.
	sess := &store.Session{TenantID: tid, ID: id.New(id.Session), IdentityID: iid, TokenHash: id.Hash(id.Secret(16)),
		AMR: []string{"otp"}, ACR: session.AAL1, AuthenticatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := h.s.Q().CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	h.do("GET", base+"/"+iid+"/sessions", h.owner, nil).decode(t, &list)
	if len(list.Data) != 1 || list.Data[0]["acr"] != session.AAL1 {
		t.Fatalf("sessions %+v", list)
	}
	r = h.do("PATCH", base+"/"+iid, h.owner, map[string]any{"state": "disabled"}, "If-Match", `"v2"`)
	h.expect(r, 200, "")
	if r.m(t)["state"] != "disabled" {
		t.Fatalf("state %s", r.body)
	}
	h.do("GET", base+"/"+iid+"/sessions", h.owner, nil).decode(t, &list)
	if len(list.Data) != 0 {
		t.Fatalf("active sessions after disable %+v", list)
	}
	h.do("GET", base+"/"+iid+"/sessions?active=false", h.owner, nil).decode(t, &list)
	if len(list.Data) != 1 || list.Data[0]["revoke_cause"] != session.CauseAdmin {
		t.Fatalf("all sessions %+v", list)
	}
	h.expect(h.do("PATCH", base+"/"+iid, h.owner, map[string]any{"state": "gone"}, "If-Match", `"v3"`), 400, "validation_failed")

	// Credentials.
	name := "MacBook"
	cred := &store.Credential{TenantID: tid, ID: id.New(id.Credential), IdentityID: iid, Type: "passkey", Name: &name,
		WebAuthnID: []byte("cred-1"), Data: json.RawMessage(`{"id":"Y3JlZC0x","transport":["internal","hybrid"],
		"flags":{"backupEligible":true,"backupState":true},"authenticator":{"AAGUID":"rc4AAjW8xgFHVxsRkbj9kQ=="}}`)}
	if err := h.s.Q().CreateCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	h.do("GET", base+"/"+iid+"/credentials", h.owner, nil).decode(t, &list)
	if len(list.Data) != 1 {
		t.Fatalf("credentials %+v", list)
	}
	c := list.Data[0]
	if c["aaguid"] != "adce0002-35bc-c601-4757-1b1191b8fd91" || c["backed_up"] != true || len(c["transports"].([]any)) != 2 || c["name"] != name {
		t.Fatalf("credential %v", c)
	}
	h.expect(h.do("DELETE", base+"/"+iid+"/credentials/crd_none", h.owner, nil), 404, "not_found")
	h.expect(h.do("DELETE", base+"/"+iid+"/credentials/"+cred.ID, h.owner, nil), 204, "")
	h.do("GET", base+"/"+iid+"/credentials", h.owner, nil).decode(t, &list)
	if len(list.Data) != 0 {
		t.Fatalf("credentials after delete %+v", list)
	}

	// Unlock: a support agent removes the lock.
	if err := h.s.Q().LockIdentity(ctx, tid, iid, time.Now().Add(15*time.Minute), "code_guessing"); err != nil {
		t.Fatal(err)
	}
	r = h.do("GET", base+"/"+iid, h.owner, nil)
	r.decode(t, &ident)
	if ident.Lock == nil || ident.Lock["cause"] != "code_guessing" {
		t.Fatalf("lock %s", r.body)
	}
	sa, _ := h.key(admin.RoleSupportAgent, []string{tid})
	r = h.do("POST", base+"/"+iid+"/unlock", sa, nil)
	h.expect(r, 200, "")
	ident.Lock = nil
	r.decode(t, &ident)
	if ident.Lock != nil {
		t.Fatalf("lock after unlock %s", r.body)
	}
	h.expect(h.do("DELETE", base+"/"+iid+"/sessions", sa, nil), 204, "")
	h.expect(h.do("DELETE", base+"/"+iid, sa, nil), 403, "forbidden")

	// Delete.
	h.expect(h.do("DELETE", base+"/"+iid, h.owner, nil), 204, "")
	h.expect(h.do("GET", base+"/"+iid, h.owner, nil), 404, "not_found")
	h.expect(h.do("DELETE", base+"/"+iid, h.owner, nil), 404, "not_found")
	h.expect(h.do("POST", base+"/"+iid+"/unlock", h.owner, nil), 404, "not_found")
}

// TestIdentityCreateVerified makes sure that "verified": true marks each identifier
// from the traits as verified, and that "verified": false marks none.
func TestIdentityCreateVerified(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("verified")
	schema := map[string]any{"type": "object", "required": []string{"email"}, "properties": map[string]any{
		"email":        map[string]any{"type": "string", "x-oathid": map[string]any{"identifier": "email"}},
		"backup_email": map[string]any{"type": "string", "x-oathid": map[string]any{"identifier": "email"}},
	}}
	h.expect(h.do("POST", "/tenants/"+tid+"/schemas", h.owner, map[string]any{"id": "sch_two", "name": "Two", "schema": schema}), 201, "")
	base := "/tenants/" + tid + "/identities"
	for _, c := range []struct {
		body map[string]any
		want map[string]bool
	}{
		{map[string]any{"schema_id": "sch_two", "verified": true, "traits": map[string]any{"email": "Ada@Example.com", "backup_email": "bob@example.com"}},
			map[string]bool{"ada@example.com": true, "bob@example.com": true}},
		{map[string]any{"schema_id": "sch_two", "verified": false, "traits": map[string]any{"email": "cy@example.com", "backup_email": "dan@example.com"}},
			map[string]bool{"cy@example.com": false, "dan@example.com": false}},
		{map[string]any{"schema_id": "sch_two", "traits": map[string]any{"email": "eve@example.com"}},
			map[string]bool{"eve@example.com": false}},
		{map[string]any{"verified": true, "traits": map[string]any{"email": "fay@example.com"}},
			map[string]bool{"fay@example.com": true}},
	} {
		r := h.do("POST", base, h.owner, c.body)
		h.expect(r, 201, "")
		var ident struct {
			Identifiers []struct {
				Value      string  `json:"value"`
				Verified   bool    `json:"verified"`
				VerifiedAt *string `json:"verified_at"`
			} `json:"identifiers"`
		}
		r.decode(t, &ident)
		if len(ident.Identifiers) != len(c.want) {
			t.Fatalf("identifiers %s", r.body)
		}
		for _, idf := range ident.Identifiers {
			if want, ok := c.want[idf.Value]; !ok || idf.Verified != want || (idf.VerifiedAt != nil) != want {
				t.Fatalf("identifier %s: %s", idf.Value, r.body)
			}
		}
	}

	// Each identifier from the Admin API has the source admin.
	var other int
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM identifiers WHERE tenant_id = $1
		AND source IS DISTINCT FROM 'admin'`, tid).Scan(&other); err != nil || other != 0 {
		t.Fatalf("identifiers without the source admin: %d %v", other, err)
	}

	// With "verified": true, the errors of the traits stay the same.
	h.expect(h.do("POST", base, h.owner, map[string]any{"verified": true, "schema_id": "sch_none", "traits": map[string]any{"email": "gus@example.com"}}),
		400, "validation_failed")
	h.expect(h.do("POST", base, h.owner, map[string]any{"verified": true, "traits": map[string]any{"name": "No email"}}), 400, "validation_failed")
	h.expect(h.do("POST", base, h.owner, map[string]any{"verified": true, "traits": map[string]any{"email": "fay@example.com"}}), 409, "identifier_taken")
}

func TestIdempotency(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("idem")
	base := "/tenants/" + tid + "/identities"
	body := map[string]any{"traits": map[string]any{"email": "idem@example.com"}}

	r1 := h.do("POST", base, h.owner, body, "Idempotency-Key", "k-1")
	h.expect(r1, 201, "")
	r2 := h.do("POST", base, h.owner, body, "Idempotency-Key", "k-1")
	h.expect(r2, 201, "")
	if !bytes.Equal(r1.body, r2.body) || r2.header.Get("ETag") != r1.header.Get("ETag") ||
		r2.header.Get("Content-Type") != "application/json" {
		t.Fatalf("replay differs:\n%s\n%s", r1.body, r2.body)
	}
	other := map[string]any{"traits": map[string]any{"email": "other@example.com"}}
	h.expect(h.do("POST", base, h.owner, other, "Idempotency-Key", "k-1"), 422, "idempotency_key_reused")
	// An error is not stored: the same key works after a fix.
	h.expect(h.do("POST", base, h.owner, map[string]any{}, "Idempotency-Key", "k-2"), 400, "validation_failed")
	h.expect(h.do("POST", base, h.owner, other, "Idempotency-Key", "k-2"), 201, "")
	// A different API key has a different scope.
	k2, _ := h.key(admin.RoleOwner, nil)
	h.expect(h.do("POST", base, k2, body, "Idempotency-Key", "k-1"), 409, "identifier_taken")

	// A repeated key while the first request is in progress gets conflict.
	busy := map[string]any{"traits": map[string]any{"email": "busy@example.com"}}
	raw, _ := json.Marshal(busy)
	sum := sha256.Sum256(raw)
	scope := h.ownerID + " POST /admin/v1" + base
	claimed, err := h.s.Q().ClaimIdempotent(context.Background(), scope, "k-busy", sum[:])
	if err != nil || !claimed {
		t.Fatalf("claim %v %v", claimed, err)
	}
	h.expect(h.do("POST", base, h.owner, busy, "Idempotency-Key", "k-busy"), 409, "conflict")
	h.expect(h.do("POST", base, h.owner, other, "Idempotency-Key", "k-busy"), 422, "idempotency_key_reused")
	if err := h.s.Q().ReleaseIdempotent(context.Background(), scope, "k-busy"); err != nil {
		t.Fatal(err)
	}
	h.expect(h.do("POST", base, h.owner, busy, "Idempotency-Key", "k-busy"), 201, "")

	// The secret of a webhook replays, and the stored body is encrypted.
	wb := map[string]any{"url": "https://hooks.example.com/in", "event_types": []string{"oathid.identity.created"}}
	w1 := h.do("POST", "/tenants/"+tid+"/webhooks", h.owner, wb, "Idempotency-Key", "w-1")
	h.expect(w1, 201, "")
	w2 := h.do("POST", "/tenants/"+tid+"/webhooks", h.owner, wb, "Idempotency-Key", "w-1")
	if !bytes.Equal(w1.body, w2.body) {
		t.Fatal("the webhook replay differs")
	}
	secret := w1.m(t)["secret"].(string)
	var n int
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM idempotency_keys WHERE position($1::bytea in body) > 0`,
		[]byte(secret)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("the stored response holds the secret in clear text")
	}
}

func TestConfiguration(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tid := h.tenant("cfg")
	base := "/tenants/" + tid

	// Risk policy: the default has the ETag "v0".
	r := h.do("GET", base+"/risk-policy", h.owner, nil)
	h.expect(r, 200, "")
	if r.header.Get("ETag") != `"v0"` || r.m(t)["delay_ms"].(float64) != 1500 {
		t.Fatalf("risk policy %s %v", r.body, r.header)
	}
	// The optional fields of code_guessing show their defaults.
	if cg := r.m(t)["code_guessing"].(map[string]any); cg["max_failures"] != float64(10) || cg["free_codes"] != float64(3) ||
		cg["max_code_wait_seconds"] != float64(7200) {
		t.Fatalf("code_guessing %v", cg)
	}
	policy := map[string]any{
		"ip_velocity":         map[string]any{"window_seconds": 1, "delay_threshold": 1000000, "block_threshold": 1000000},
		"identifier_velocity": map[string]any{"window_seconds": 1, "delay_threshold": 1000000, "block_threshold": 1000000},
		"ip_identifiers":      map[string]any{"window_seconds": 1, "delay_threshold": 1000000, "block_threshold": 1000000},
		"code_guessing":       map[string]any{"max_failures": 1000000, "lock_seconds": 1},
		"delay_ms":            0,
	}
	h.expect(h.do("PUT", base+"/risk-policy", h.owner, policy), 428, "precondition_required")
	r = h.do("PUT", base+"/risk-policy", h.owner, policy, "If-Match", `"v0"`)
	h.expect(r, 200, "")
	if r.header.Get("ETag") != `"v1"` {
		t.Fatalf("ETag %q", r.header.Get("ETag"))
	}
	p, _ := h.s.Q().GetRiskPolicy(ctx, tid)
	if p.Policy.CodeGuessing.MaxFailures != 1000000 || p.Policy.DelayMS != 0 {
		t.Fatalf("stored policy %+v", p.Policy)
	}
	h.expect(h.do("PUT", base+"/risk-policy", h.owner, policy, "If-Match", `"v0"`), 412, "precondition_failed")
	r = h.do("PUT", base+"/risk-policy", h.owner, map[string]any{"delay_ms": 20000, "code_guessing": map[string]any{"max_failures": 0}}, "If-Match", `"v1"`)
	h.expect(r, 400, "validation_failed")
	for _, ptr := range []string{"/delay_ms", "/ip_velocity", "/code_guessing/max_failures", "/code_guessing/lock_seconds"} {
		if !strings.Contains(string(r.body), `"`+ptr+`"`) {
			t.Fatalf("no error for %s: %s", ptr, r.body)
		}
	}
	// free_codes and max_code_wait_seconds: optional, from 0 to their maximum.
	policy["code_guessing"] = map[string]any{"max_failures": 10, "lock_seconds": 900, "free_codes": -1, "max_code_wait_seconds": 86401}
	r = h.do("PUT", base+"/risk-policy", h.owner, policy, "If-Match", `"v1"`)
	h.expect(r, 400, "validation_failed")
	for _, ptr := range []string{"/code_guessing/free_codes", "/code_guessing/max_code_wait_seconds"} {
		if !strings.Contains(string(r.body), `"`+ptr+`"`) {
			t.Fatalf("no error for %s: %s", ptr, r.body)
		}
	}
	policy["code_guessing"] = map[string]any{"max_failures": 10, "lock_seconds": 900, "free_codes": 0, "max_code_wait_seconds": 0}
	r = h.do("PUT", base+"/risk-policy", h.owner, policy, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if cg := r.m(t)["code_guessing"].(map[string]any); cg["free_codes"] != float64(0) || cg["max_code_wait_seconds"] != float64(0) {
		t.Fatalf("code_guessing %v", cg)
	}

	// Flow definitions.
	r = h.do("GET", base+"/flow-definitions/sign_in", h.owner, nil)
	h.expect(r, 200, "")
	if r.header.Get("ETag") != `"v0"` || r.m(t)["type"] != "sign_in" {
		t.Fatalf("flow definition %s", r.body)
	}
	h.expect(h.do("GET", base+"/flow-definitions/other", h.owner, nil), 404, "not_found")
	r = h.do("PUT", base+"/flow-definitions/sign_in", h.owner, map[string]any{"enabled": true, "methods": []string{"email_code"},
		"registration_enabled": false}, "If-Match", `"v0"`)
	h.expect(r, 200, "")
	fd := r.m(t)
	if r.header.Get("ETag") != `"v1"` || fd["registration_enabled"] != false || len(fd["methods"].([]any)) != 1 {
		t.Fatalf("flow definition %s", r.body)
	}
	h.expect(h.do("PUT", base+"/flow-definitions/verification", h.owner, map[string]any{"enabled": true, "methods": []string{"passkey"}},
		"If-Match", `"v0"`), 400, "validation_failed")
	h.expect(h.do("PUT", base+"/flow-definitions/registration", h.owner, map[string]any{"enabled": true, "methods": []string{}},
		"If-Match", `"v0"`), 400, "validation_failed")

	// Schemas.
	schema := map[string]any{"type": "object", "properties": map[string]any{"email": map[string]any{"type": "string",
		"x-oathid": map[string]any{"identifier": "email"}}}, "required": []string{"email"}}
	r = h.do("POST", base+"/schemas", h.owner, map[string]any{"id": "sch_v2", "name": "V2", "schema": schema})
	h.expect(r, 201, "")
	h.expect(h.do("POST", base+"/schemas", h.owner, map[string]any{"name": "Bad", "schema": map[string]any{"type": 5}}), 400, "validation_failed")
	h.expect(h.do("POST", base+"/schemas", h.owner, map[string]any{"id": "sch_v2", "name": "Again", "schema": schema}), 409, "conflict")
	h.expect(h.do("GET", base+"/schemas/sch_v2", h.owner, nil), 200, "")
	var list struct {
		Data []map[string]any `json:"data"`
	}
	h.do("GET", base+"/schemas", h.owner, nil).decode(t, &list)
	if len(list.Data) != 2 {
		t.Fatalf("schemas %+v", list)
	}
	// An identity with the new schema.
	h.expect(h.do("POST", base+"/identities", h.owner, map[string]any{"schema_id": "sch_v2", "traits": map[string]any{"email": "s@example.com"}}), 201, "")

	// Themes.
	r = h.do("POST", base+"/themes", h.owner, map[string]any{"name": "Default", "tokens": map[string]any{"color.primary": "#0050ff"},
		"legal_links": []map[string]any{{"key": "privacy", "url": "https://example.com/privacy"}}})
	h.expect(r, 201, "")
	th := r.m(t)
	thid := th["id"].(string)
	if th["client_id"] != nil || th["tokens"].(map[string]any)["color.primary"] != "#0050ff" {
		t.Fatalf("theme %v", th)
	}
	r = h.do("PATCH", base+"/themes/"+thid, h.owner, map[string]any{"tokens": map[string]any{"color.primary": nil, "radius": "4px"},
		"logo_url": "https://example.com/logo.svg"}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	th = r.m(t)
	if _, ok := th["tokens"].(map[string]any)["color.primary"]; ok || th["logo_url"] != "https://example.com/logo.svg" ||
		len(th["legal_links"].([]any)) != 1 {
		t.Fatalf("patched theme %v", th)
	}
	h.expect(h.do("POST", base+"/themes", h.owner, map[string]any{"name": "C", "client_id": "cli_nothere"}), 400, "validation_failed")
	h.expect(h.do("DELETE", base+"/themes/"+thid, h.owner, nil), 204, "")
	h.expect(h.do("GET", base+"/themes/"+thid, h.owner, nil), 404, "not_found")

	// Keys.
	var keyList struct {
		Data []map[string]any `json:"data"`
	}
	h.do("GET", base+"/keys", h.owner, nil).decode(t, &keyList)
	// A current key and a next key of each algorithm.
	if len(keyList.Data) != 4 {
		t.Fatalf("keys %+v", keyList)
	}
	nextKID := map[string]string{} // by algorithm
	for _, k := range keyList.Data {
		if _, ok := k["public_jwk"].(map[string]any)["d"]; ok {
			t.Fatal("the key list shows a private key")
		}
		if k["state"] == "next" {
			nextKID[k["alg"].(string)] = k["kid"].(string)
		}
	}
	if nextKID["RS256"] == "" || nextKID["ES256"] == "" {
		t.Fatalf("keys %+v", keyList)
	}
	r = h.do("POST", base+"/keys/rotate", h.owner, nil)
	h.expect(r, 200, "")
	r.decode(t, &keyList)
	states := map[string]string{}
	count := map[string]int{}
	for _, k := range keyList.Data {
		states[k["kid"].(string)] = k["state"].(string)
		count[k["alg"].(string)+":"+k["state"].(string)]++
	}
	// The rotation changes the keys of the two algorithms.
	if len(keyList.Data) != 6 || states[nextKID["RS256"]] != "current" || states[nextKID["ES256"]] != "current" {
		t.Fatalf("keys after rotation %+v", keyList)
	}
	for _, alg := range []string{"RS256", "ES256"} {
		for _, st := range []string{"next", "current", "previous"} {
			if count[alg+":"+st] != 1 {
				t.Fatalf("keys after rotation: %s %s: %d", alg, st, count[alg+":"+st])
			}
		}
	}
	h.do("GET", base+"/keys", h.owner, nil).decode(t, &keyList)
	if len(keyList.Data) != 6 {
		t.Fatalf("keys after rotation %+v", keyList)
	}
}

func TestWebhooksAndAudit(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tid := h.tenant("hooks")
	base := "/tenants/" + tid

	r := h.do("POST", base+"/webhooks", h.owner, map[string]any{"url": "https://hooks.example.com/in",
		"event_types": []string{"oathid.identity.created", "oathid.credential.removed"}, "description": "CRM"})
	h.expect(r, 201, "")
	wh := r.m(t)
	if !strings.HasPrefix(wh["secret"].(string), "whsec_") || wh["enabled"] != true || r.header.Get("ETag") != `"v1"` {
		t.Fatalf("webhook %v", wh)
	}
	wid := wh["id"].(string)
	stored, err := h.s.Q().GetWebhook(ctx, tid, wid)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := storetest.MasterKey(t).Open(stored.SecretEnc, tid+":"+wid)
	if err != nil || string(plain) != wh["secret"] {
		t.Fatalf("stored secret %v", err)
	}
	r = h.do("GET", base+"/webhooks/"+wid, h.owner, nil)
	h.expect(r, 200, "")
	if _, ok := r.m(t)["secret"]; ok {
		t.Fatal("GET shows the secret")
	}
	h.expect(h.do("POST", base+"/webhooks", h.owner, map[string]any{"url": "https://x.example.com", "event_types": []string{"oathid.nothing"}}), 400, "validation_failed")
	h.expect(h.do("POST", base+"/webhooks", h.owner, map[string]any{"url": "https://x.example.com", "event_types": []string{}}), 400, "validation_failed")

	// Test event.
	r = h.do("POST", base+"/webhooks/"+wid+"/test", h.owner, nil)
	h.expect(r, 202, "")
	eventID, _ := r.m(t)["event_id"].(string)
	if !strings.HasPrefix(eventID, "evt_") {
		t.Fatalf("test %s", r.body)
	}
	out, err := h.s.Q().ListOutbox(ctx, tid, store.OutboxWebhook, 10)
	if err != nil || len(out) != 1 || !strings.Contains(string(out[0].Payload), eventID) || *out[0].WebhookID != wid {
		t.Fatalf("outbox %+v %v", out, err)
	}
	h.expect(h.do("POST", base+"/webhooks/whk_none/test", h.owner, nil), 404, "not_found")

	// The event of a new identity goes to the outbox.
	h.expect(h.do("POST", base+"/identities", h.owner, map[string]any{"traits": map[string]any{"email": "w@example.com"}}), 201, "")
	out, _ = h.s.Q().ListOutbox(ctx, tid, store.OutboxWebhook, 10)
	if len(out) != 2 || !strings.Contains(string(out[0].Payload), "oathid.identity.created") {
		t.Fatalf("outbox after identity %+v", out)
	}

	// PATCH and delete.
	r = h.do("PATCH", base+"/webhooks/"+wid, h.owner, map[string]any{"enabled": false}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if r.m(t)["enabled"] != false || r.header.Get("ETag") != `"v2"` {
		t.Fatalf("patched webhook %s", r.body)
	}
	h.expect(h.do("PATCH", base+"/webhooks/"+wid, h.owner, map[string]any{"event_types": nil}, "If-Match", `"v2"`), 400, "validation_failed")
	h.expect(h.do("DELETE", base+"/webhooks/"+wid, h.owner, nil), 204, "")

	// The audit events show the changes, the newest first.
	var list struct {
		Data       []map[string]any `json:"data"`
		NextCursor *string          `json:"next_cursor"`
	}
	r = h.do("GET", base+"/audit-events", h.owner, nil)
	h.expect(r, 200, "")
	r.decode(t, &list)
	var actions []string
	for _, e := range list.Data {
		actions = append(actions, e["action"].(string))
	}
	want := []string{"webhook.deleted", "webhook.updated", "identity.created", "webhook.tested", "webhook.created", "tenant.created"}
	if strings.Join(actions, ",") != strings.Join(want, ",") {
		t.Fatalf("actions %v, want %v", actions, want)
	}
	first := list.Data[0]
	actor := first["actor"].(map[string]any)
	if actor["type"] != "api_key" || actor["id"] == nil || first["target"].(map[string]any)["id"] != wid {
		t.Fatalf("audit event %v", first)
	}
	if first["trace_id"] == nil || first["ip_address"] == nil {
		t.Fatalf("audit event without trace or IP %v", first)
	}
	h.do("GET", base+"/audit-events?action=webhook.created", h.owner, nil).decode(t, &list)
	if len(list.Data) != 1 {
		t.Fatalf("filter %+v", list)
	}
	h.do("GET", base+"/audit-events?target="+wid+"&limit=2", h.owner, nil).decode(t, &list)
	if len(list.Data) != 2 || list.NextCursor == nil {
		t.Fatalf("filter by target %+v", list)
	}
	h.do("GET", base+"/audit-events?target="+wid+"&limit=2&cursor="+*list.NextCursor, h.owner, nil).decode(t, &list)
	if len(list.Data) != 2 || list.Data[1]["action"] != "webhook.created" {
		t.Fatalf("page 2 %+v", list)
	}
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	h.do("GET", base+"/audit-events?since="+future, h.owner, nil).decode(t, &list)
	if len(list.Data) != 0 {
		t.Fatalf("since %+v", list)
	}
	h.expect(h.do("GET", base+"/audit-events?since=yesterday", h.owner, nil), 400, "validation_failed")
}

func TestAPIKeys(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("keys")

	h.expect(h.do("POST", "/api-keys", h.owner, map[string]any{"name": "CI", "role": "tenant_admin", "tenant_ids": []string{"ten_nothere"}}), 400, "validation_failed")
	h.expect(h.do("POST", "/api-keys", h.owner, map[string]any{"name": "CI", "role": "root"}), 400, "validation_failed")
	h.expect(h.do("POST", "/api-keys", h.owner, map[string]any{"name": "CI", "role": "owner", "tenant_ids": []string{tid}}), 400, "validation_failed")
	r := h.do("POST", "/api-keys", h.owner, map[string]any{"name": "CI", "role": "tenant_admin", "tenant_ids": []string{tid}})
	h.expect(r, 201, "")
	k := r.m(t)
	key := k["key"].(string)
	if !strings.HasPrefix(key, "oak_") || k["role"] != "tenant_admin" || len(k["tenant_ids"].([]any)) != 1 {
		t.Fatalf("api key %v", k)
	}
	h.expect(h.do("GET", "/tenants/"+tid, key, nil), 200, "")

	var list struct {
		Data []map[string]any `json:"data"`
	}
	r = h.do("GET", "/api-keys", h.owner, nil)
	h.expect(r, 200, "")
	if strings.Contains(string(r.body), key) || strings.Contains(string(r.body), "key_hash") {
		t.Fatal("the list shows a secret")
	}
	r.decode(t, &list)
	if len(list.Data) != 2 {
		t.Fatalf("api keys %+v", list)
	}

	// A key cannot revoke itself.
	_, ownerID := h.key(admin.RoleOwner, nil)
	ownerKey := h.owner
	var self string
	for _, item := range list.Data {
		if item["role"] == "owner" {
			self = item["id"].(string)
		}
	}
	h.expect(h.do("DELETE", "/api-keys/"+self, ownerKey, nil), 409, "conflict")
	h.expect(h.do("DELETE", "/api-keys/"+k["id"].(string), ownerKey, nil), 204, "")
	h.expect(h.do("GET", "/tenants/"+tid, key, nil), 401, "unauthenticated")
	h.expect(h.do("DELETE", "/api-keys/"+k["id"].(string), ownerKey, nil), 204, "")
	h.expect(h.do("DELETE", "/api-keys/key_nothere", ownerKey, nil), 404, "not_found")
	h.expect(h.do("DELETE", "/api-keys/"+ownerID, ownerKey, nil), 204, "")

	// The use of a key is recorded in the background.
	deadline := time.Now().Add(3 * time.Second)
	for {
		ks, _, err := h.s.Q().ListAPIKeys(context.Background(), store.Page{})
		if err != nil {
			t.Fatal(err)
		}
		used := false
		for _, k := range ks {
			if k.ID == self && k.LastUsedAt != nil {
				used = true
			}
		}
		if used {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the last use of the key is not recorded")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestTenantSignInForm: the default value of sign_in_form is combined. The Admin API
// accepts uniform and refuses a different value. null returns to the default (issue
// #41).
func TestTenantSignInForm(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("form")
	form := func(r resp) any {
		t.Helper()
		var out struct {
			Settings map[string]any `json:"settings"`
		}
		if err := json.Unmarshal(r.body, &out); err != nil {
			t.Fatal(err)
		}
		return out.Settings["sign_in_form"]
	}
	r := h.do("GET", "/tenants/"+tid, h.owner, nil)
	h.expect(r, 200, "")
	if got := form(r); got != "combined" {
		t.Fatalf("default %v", got)
	}
	r = h.do("PATCH", "/tenants/"+tid, h.owner, `{"settings":{"sign_in_form":"open"}}`, "If-Match", `"v1"`)
	h.expect(r, 400, "validation_failed")
	if !strings.Contains(string(r.body), "/settings/sign_in_form") || !strings.Contains(string(r.body), "invalid_enum") {
		t.Fatalf("errors %s", r.body)
	}
	r = h.do("PATCH", "/tenants/"+tid, h.owner, `{"settings":{"sign_in_form":"uniform"}}`, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if got := form(r); got != "uniform" {
		t.Fatalf("after the change %v", got)
	}
	tn, err := h.s.Q().GetTenant(context.Background(), tid)
	if err != nil || !tn.Settings.UniformSignIn() {
		t.Fatalf("stored settings %+v %v", tn, err)
	}
	r = h.do("PATCH", "/tenants/"+tid, h.owner, `{"settings":{"sign_in_form":null}}`, "If-Match", `"v2"`)
	h.expect(r, 200, "")
	if got := form(r); got != "combined" {
		t.Fatalf("after null %v", got)
	}
}
