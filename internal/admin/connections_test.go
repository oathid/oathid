package admin_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/oathid/oathid/internal/admin"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

const testClientSecret = "test-only-client-secret-value"

func oidcConnection() map[string]any {
	return map[string]any{
		"type": "oidc", "name": "Test IdP", "enabled": true, "client_id": "client-1", "client_secret": testClientSecret,
		"issuer": "https://idp.example.com", "trust_email_verified": true,
	}
}

func applePEM(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// A read of a connection does not give the client secret or the private key: only
// client_secret_set and private_key_set.
func TestConnectionReadHasNoSecret(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("con")
	base := "/tenants/" + tid + "/connections"
	key := applePEM(t)

	r := h.do("POST", base, h.owner, oidcConnection())
	h.expect(r, 201, "")
	if r.header.Get("ETag") != `"v1"` {
		t.Fatalf("ETag %q", r.header.Get("ETag"))
	}
	c := r.m(t)
	cid := c["id"].(string)
	if !id.HasPrefix(cid, id.Connection) || c["client_secret_set"] != true || c["preset"] != nil || c["type"] != "oidc" ||
		c["button"] != true || len(c["domains"].([]any)) != 0 ||
		c["callback_url"] != "https://con.example.com/v1/connections/"+cid+"/callback" {
		t.Fatalf("connection %v", c)
	}
	if got := c["scopes"].([]any); len(got) != 3 || got[0] != "openid" {
		t.Fatalf("default scopes %v", got)
	}
	if got := c["mapping"].(map[string]any); got["email"] != "email" || got["name"] != "name" {
		t.Fatalf("default mapping %v", got)
	}

	r = h.do("POST", base, h.owner, map[string]any{
		"type": "oidc", "preset": "apple", "name": "Apple", "enabled": true, "client_id": "com.example.web",
		"apple": map[string]any{"team_id": "TEAM123456", "key_id": "KEY1234567", "private_key": key},
	})
	h.expect(r, 201, "")
	apple := r.m(t)
	appleID := apple["id"].(string)
	if apple["issuer"] != "https://appleid.apple.com" || apple["trust_email_verified"] != true || apple["client_secret_set"] != false {
		t.Fatalf("apple connection %v", apple)
	}
	if a := apple["apple"].(map[string]any); a["private_key_set"] != true || a["team_id"] != "TEAM123456" || a["private_key"] != nil {
		t.Fatalf("apple member %v", a)
	}

	reads := []resp{
		h.do("GET", base+"/"+cid, h.owner, nil),
		h.do("GET", base+"/"+appleID, h.owner, nil),
		h.do("GET", base, h.owner, nil),
	}
	for _, r := range reads {
		h.expect(r, 200, "")
		body := string(r.body)
		if strings.Contains(body, testClientSecret) || strings.Contains(body, "PRIVATE KEY") || strings.Contains(body, `"client_secret"`) ||
			strings.Contains(body, `"private_key"`) {
			t.Fatalf("a read contains a secret: %s", body)
		}
	}
	var list struct {
		Data []map[string]any `json:"data"`
	}
	reads[2].decode(t, &list)
	if len(list.Data) != 2 || list.Data[0]["client_secret_set"] != true {
		t.Fatalf("list %v", list)
	}

	// The store keeps the secrets encrypted.
	stored, err := h.s.Q().GetConnection(context.Background(), tid, cid)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored.ClientSecretEnc), testClientSecret) {
		t.Fatal("the store keeps the client secret in clear text")
	}
	plain, err := h.km.MasterKey().Open(stored.ClientSecretEnc, connectors.SecretAAD(tid, cid, connectors.SecretClient))
	if err != nil || string(plain) != testClientSecret {
		t.Fatalf("decrypt the client secret: %v", err)
	}
	// The ciphertext of one connection does not decrypt for a different connection.
	if _, err := h.km.MasterKey().Open(stored.ClientSecretEnc, connectors.SecretAAD(tid, appleID, connectors.SecretClient)); err == nil {
		t.Fatal("the ciphertext decrypts for a different connection")
	}

	// The auditor reads connections. The support agent does not.
	auditor, _ := h.key("auditor", allTenants)
	h.expect(h.do("GET", base+"/"+cid, auditor, nil), 200, "")
	support, _ := h.key("support_agent", allTenants)
	h.expect(h.do("GET", base+"/"+cid, support, nil), 403, "forbidden")
}

func TestConnectionUpdateAndDelete(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("conup")
	base := "/tenants/" + tid + "/connections"
	r := h.do("POST", base, h.owner, oidcConnection())
	h.expect(r, 201, "")
	cid := r.m(t)["id"].(string)
	path := base + "/" + cid

	h.expect(h.do("PATCH", path, h.owner, map[string]any{"name": "New"}), 428, "precondition_required")
	h.expect(h.do("PATCH", path, h.owner, map[string]any{"name": "New"}, "If-Match", `"v9"`), 412, "precondition_failed")

	// A patch without client_secret keeps the secret.
	r = h.do("PATCH", path, h.owner, map[string]any{"name": "New", "enabled": false, "scopes": []string{"openid"}}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if c := r.m(t); c["name"] != "New" || c["enabled"] != false || c["client_secret_set"] != true || r.header.Get("ETag") != `"v2"` {
		t.Fatalf("patched %v", c)
	}
	before, _ := h.s.Q().GetConnection(context.Background(), tid, cid)

	// A new secret replaces the secret.
	r = h.do("PATCH", path, h.owner, map[string]any{"client_secret": "a-new-test-secret"}, "If-Match", `"v2"`)
	h.expect(r, 200, "")
	after, _ := h.s.Q().GetConnection(context.Background(), tid, cid)
	if string(after.ClientSecretEnc) == string(before.ClientSecretEnc) {
		t.Fatal("the new secret did not replace the secret")
	}
	if strings.Contains(string(r.body), "a-new-test-secret") {
		t.Fatalf("the response contains the secret: %s", r.body)
	}

	expectFieldError(t, h, h.do("PATCH", path, h.owner, map[string]any{"client_secret": nil}, "If-Match", `"v3"`), "/client_secret", "required")
	expectFieldError(t, h, h.do("PATCH", path, h.owner, map[string]any{"type": "oauth2"}, "If-Match", `"v3"`), "/type", "not_permitted")
	expectFieldError(t, h, h.do("PATCH", path, h.owner, map[string]any{"preset": "google"}, "If-Match", `"v3"`), "/preset", "not_permitted")
	// The same type and preset are not a change.
	h.expect(h.do("PATCH", path, h.owner, map[string]any{"type": "oidc", "preset": nil}, "If-Match", `"v3"`), 200, "")

	// The deletion removes the credentials of the accounts of the connection.
	ctx := context.Background()
	ident := &store.Identity{TenantID: tid, ID: id.New(id.Identity), SchemaID: store.DefaultSchemaID, State: "active",
		Traits: json.RawMessage(`{"email":"ada@example.com"}`)}
	if err := h.s.Q().CreateIdentity(ctx, ident); err != nil {
		t.Fatal(err)
	}
	cred := &store.Credential{TenantID: tid, ID: id.New(id.Credential), IdentityID: ident.ID, Type: store.CredentialConnection,
		Data: json.RawMessage(`{"connection_id":"` + cid + `"}`)}
	if err := h.s.Q().CreateCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	if err := h.s.Q().CreateConnectionAccount(ctx, tid, cid, "subject-1", cred.ID); err != nil {
		t.Fatal(err)
	}
	r = h.do("GET", "/tenants/"+tid+"/identities/"+ident.ID+"/credentials", h.owner, nil)
	h.expect(r, 200, "")
	var creds struct {
		Data []map[string]any `json:"data"`
	}
	r.decode(t, &creds)
	if len(creds.Data) != 1 || creds.Data[0]["type"] != "connection" || creds.Data[0]["connection_id"] != cid ||
		strings.Contains(string(r.body), "subject-1") {
		t.Fatalf("credentials %s", r.body)
	}
	h.expect(h.do("DELETE", path, h.owner, nil), 204, "")
	h.expect(h.do("GET", path, h.owner, nil), 404, "not_found")
	h.expect(h.do("DELETE", path, h.owner, nil), 404, "not_found")
	if cs, err := h.s.Q().ListCredentials(ctx, tid, ident.ID); err != nil || len(cs) != 0 {
		t.Fatalf("credentials after the deletion: %v %v", cs, err)
	}
	r = h.do("GET", "/tenants/"+tid+"/audit-events?action=connection.deleted", h.owner, nil)
	var audits struct {
		Data []struct {
			Details map[string]any `json:"details"`
		} `json:"data"`
	}
	r.decode(t, &audits)
	if len(audits.Data) != 1 || audits.Data[0].Details["credentials_removed"] != float64(1) {
		t.Fatalf("audit events %s", r.body)
	}
	r = h.do("GET", "/tenants/"+tid+"/audit-events?action=credential.removed", h.owner, nil)
	r.decode(t, &audits)
	if len(audits.Data) != 1 || audits.Data[0].Details["identity_id"] != ident.ID || audits.Data[0].Details["credential_type"] != "connection" {
		t.Fatalf("credential.removed %s", r.body)
	}
}

// A connection with accounts keeps its provider: the issuer, and the origins of the
// token endpoint and the userinfo endpoint. The subject of an account is unique only
// at one provider. Else an account at a new provider can have the subject of an
// account at the previous provider, and sign in to the identity of that account.
func TestConnectionWithAccountsKeepsItsProvider(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("conprov")
	base := "/tenants/" + tid + "/connections"
	ctx := context.Background()
	link := func(cid string) {
		t.Helper()
		ident := &store.Identity{TenantID: tid, ID: id.New(id.Identity), SchemaID: store.DefaultSchemaID, State: "active",
			Traits: json.RawMessage(`{"email":"` + cid + `@example.com"}`)}
		if err := h.s.Q().CreateIdentity(ctx, ident); err != nil {
			t.Fatal(err)
		}
		cred := &store.Credential{TenantID: tid, ID: id.New(id.Credential), IdentityID: ident.ID, Type: store.CredentialConnection,
			Data: json.RawMessage(`{"connection_id":"` + cid + `"}`)}
		if err := h.s.Q().CreateCredential(ctx, cred); err != nil {
			t.Fatal(err)
		}
		if err := h.s.Q().CreateConnectionAccount(ctx, tid, cid, "1001", cred.ID); err != nil {
			t.Fatal(err)
		}
	}

	// Without accounts, the issuer can change.
	r := h.do("POST", base, h.owner, oidcConnection())
	h.expect(r, 201, "")
	path := base + "/" + r.m(t)["id"].(string)
	h.expect(h.do("PATCH", path, h.owner, map[string]any{"issuer": "https://idp2.example.com"}, "If-Match", `"v1"`), 200, "")
	link(strings.TrimPrefix(path, base+"/"))
	expectFieldError(t, h, h.do("PATCH", path, h.owner, map[string]any{"issuer": "https://idp.example.com"}, "If-Match", `"v2"`),
		"/issuer", "not_permitted")
	h.expect(h.do("PATCH", path, h.owner, map[string]any{"name": "Renamed", "client_id": "client-2"}, "If-Match", `"v2"`), 200, "")

	r = h.do("POST", base, h.owner, map[string]any{"type": "oauth2", "name": "OAuth", "enabled": true, "client_id": "c",
		"client_secret": "s", "authorization_endpoint": "https://a.example.com/auth", "token_endpoint": "https://a.example.com/token",
		"userinfo_endpoint": "https://api.example.com/v1/user"})
	h.expect(r, 201, "")
	cid := r.m(t)["id"].(string)
	path = base + "/" + cid
	link(cid)
	for _, tc := range []struct{ member, value string }{
		{"userinfo_endpoint", "https://api.other.example.com/v1/user"},
		{"token_endpoint", "https://b.example.com/token"},
	} {
		expectFieldError(t, h, h.do("PATCH", path, h.owner, map[string]any{tc.member: tc.value}, "If-Match", `"v1"`),
			"/"+tc.member, "not_permitted")
	}
	// A different path at the same origin is the same provider, for example a new
	// version of an API.
	h.expect(h.do("PATCH", path, h.owner, map[string]any{"userinfo_endpoint": "https://API.example.com/v2/user",
		"authorization_endpoint": "https://login.example.com/auth"}, "If-Match", `"v1"`), 200, "")
}

func TestConnectionValidation(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("conval")
	base := "/tenants/" + tid + "/connections"
	with := func(changes map[string]any) map[string]any {
		m := oidcConnection()
		for k, v := range changes {
			if v == nil {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		return m
	}
	for _, tc := range []struct {
		name          string
		body          map[string]any
		pointer, code string
	}{
		{"saml member of a different type", with(map[string]any{"saml": map[string]any{"idp_metadata_url": "https://idp.example.com/m"}}),
			"/saml", "not_permitted"},
		{"no type", with(map[string]any{"type": nil}), "/type", "required"},
		{"unknown type", with(map[string]any{"type": "ldap"}), "/type", "invalid_enum"},
		{"unknown preset", with(map[string]any{"preset": "myspace"}), "/preset", "invalid_enum"},
		{"preset of a different type", with(map[string]any{"preset": "github"}), "/type", "invalid"},
		{"no name", with(map[string]any{"name": ""}), "/name", "required"},
		{"no enabled", with(map[string]any{"enabled": nil}), "/enabled", "required"},
		{"no client ID", with(map[string]any{"client_id": nil}), "/client_id", "required"},
		{"no client secret", with(map[string]any{"client_secret": nil}), "/client_secret", "required"},
		{"no issuer", with(map[string]any{"issuer": nil}), "/issuer", "required"},
		{"http issuer", with(map[string]any{"issuer": "http://idp.example.com"}), "/issuer", "invalid_url"},
		{"scope with a space", with(map[string]any{"scopes": []string{"openid email"}}), "/scopes/0", "invalid"},
		{"duplicate scope", with(map[string]any{"scopes": []string{"openid", "openid"}}), "/scopes/1", "duplicate"},
		{"trait name", with(map[string]any{"mapping": map[string]string{"a b": "email"}}), "/mapping/a b", "invalid"},
		{"saml member", with(map[string]any{"saml": map[string]any{"entity_id": "x"}}), "/saml", "not_permitted"},
		{"no button and no domain", with(map[string]any{"button": false}), "/button", "invalid"},
		{"no button and an empty list", with(map[string]any{"button": false, "domains": []string{}}), "/button", "invalid"},
		{"domain with @", with(map[string]any{"domains": []string{"@example.com"}}), "/domains/0", "invalid"},
		{"domain with one label", with(map[string]any{"domains": []string{"localhost"}}), "/domains/0", "invalid"},
		{"domain with a wildcard", with(map[string]any{"domains": []string{"*.example.com"}}), "/domains/0", "invalid"},
		{"domain with a dot at the end", with(map[string]any{"domains": []string{"example.com."}}), "/domains/0", "invalid"},
		{"domain with a space", with(map[string]any{"domains": []string{"example .com"}}), "/domains/0", "invalid"},
		{"duplicate domain", with(map[string]any{"domains": []string{"example.com", "EXAMPLE.com"}}), "/domains/1", "duplicate"},
		{"apple member", with(map[string]any{"apple": map[string]any{"team_id": "x"}}), "/apple", "not_permitted"},
		{"oauth2 without endpoints", with(map[string]any{"type": "oauth2", "issuer": nil, "authorization_endpoint": "https://a.example.com/auth",
			"token_endpoint": "https://a.example.com/token"}), "/userinfo_endpoint", "required"},
		{"apple without key", map[string]any{"type": "oidc", "preset": "apple", "name": "Apple", "enabled": true, "client_id": "c",
			"apple": map[string]any{"team_id": "T", "key_id": "K"}}, "/apple/private_key", "required"},
		{"apple with an incorrect key", map[string]any{"type": "oidc", "preset": "apple", "name": "Apple", "enabled": true, "client_id": "c",
			"apple": map[string]any{"team_id": "T", "key_id": "K", "private_key": "not a key"}}, "/apple/private_key", "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectFieldError(t, h, h.do("POST", base, h.owner, tc.body), tc.pointer, tc.code)
		})
	}
	// A preset gives its values.
	r := h.do("POST", base, h.owner, map[string]any{"type": "oauth2", "preset": "github", "name": "GitHub", "enabled": true,
		"client_id": "c", "client_secret": "s"})
	h.expect(r, 201, "")
	if c := r.m(t); c["token_endpoint"] != "https://github.com/login/oauth/access_token" || c["preset"] != "github" ||
		c["issuer"] != nil {
		t.Fatalf("github connection %v", c)
	}
}

// trust_email_verified is true by default for the presets google and apple, else
// false (record 0032, items 12 and 19). Each connection accepts true and false.
func TestConnectionTrustEmailVerified(t *testing.T) {
	h := newHarness(t)
	base := "/tenants/" + h.tenant("contrust") + "/connections"
	generic := oidcConnection()
	delete(generic, "trust_email_verified")
	for _, tc := range []struct {
		name string
		body map[string]any
		want bool
	}{
		{"generic oidc", generic, false},
		{"generic oidc, false", map[string]any{"type": "oidc", "name": "IdP", "enabled": true, "client_id": "c", "client_secret": "s",
			"issuer": "https://idp.example.com", "trust_email_verified": false}, false},
		{"generic oidc, true", oidcConnection(), true},
		{"google", map[string]any{"type": "oidc", "preset": "google", "name": "Google", "enabled": true, "client_id": "c",
			"client_secret": "s"}, true},
		{"google, false", map[string]any{"type": "oidc", "preset": "google", "name": "Google", "enabled": true, "client_id": "c",
			"client_secret": "s", "trust_email_verified": false}, false},
		{"microsoft", map[string]any{"type": "oidc", "preset": "microsoft", "name": "Microsoft", "enabled": true, "client_id": "c",
			"client_secret": "s"}, false},
		{"facebook", map[string]any{"type": "oauth2", "preset": "facebook", "name": "Facebook", "enabled": true, "client_id": "c",
			"client_secret": "s"}, false},
		{"github", map[string]any{"type": "oauth2", "preset": "github", "name": "GitHub", "enabled": true, "client_id": "c",
			"client_secret": "s"}, false},
	} {
		r := h.do("POST", base, h.owner, tc.body)
		h.expect(r, 201, "")
		if got := r.m(t)["trust_email_verified"]; got != tc.want {
			t.Errorf("%s: trust_email_verified %v, want %v", tc.name, got, tc.want)
		}
	}

	// A patch changes the value. A patch with null gives the default of the preset.
	r := h.do("POST", base, h.owner, map[string]any{"type": "oidc", "preset": "google", "name": "Google", "enabled": true,
		"client_id": "c", "client_secret": "s"})
	h.expect(r, 201, "")
	path := base + "/" + r.m(t)["id"].(string)
	r = h.do("PATCH", path, h.owner, map[string]any{"trust_email_verified": false}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if got := r.m(t)["trust_email_verified"]; got != false {
		t.Fatalf("after the patch to false: %v", got)
	}
	r = h.do("PATCH", path, h.owner, map[string]any{"trust_email_verified": nil}, "If-Match", `"v2"`)
	h.expect(r, 200, "")
	if got := r.m(t)["trust_email_verified"]; got != true {
		t.Fatalf("after the patch to null: %v", got)
	}
}

// In the dev role only, a connection can use http URLs, for a local test stack.
func TestConnectionHTTPInDevRole(t *testing.T) {
	body := oidcConnection()
	body["issuer"] = "http://oathid:8080/t/upstream"
	dev := newHarnessWith(t, func(d *admin.Deps) { d.Dev = true })
	r := dev.do("POST", "/tenants/"+dev.tenant("devcon")+"/connections", dev.owner, body)
	dev.expect(r, 201, "")
	if r.m(t)["issuer"] != "http://oathid:8080/t/upstream" {
		t.Fatalf("connection %s", r.body)
	}
	body["issuer"] = "ftp://oathid/t/upstream"
	expectFieldError(t, dev, dev.do("POST", "/tenants/"+dev.tenant("devcon2")+"/connections", dev.owner, body), "/issuer", "invalid_url")

	serve := newHarness(t)
	body["issuer"] = "http://oathid:8080/t/upstream"
	expectFieldError(t, serve, serve.do("POST", "/tenants/"+serve.tenant("servecon")+"/connections", serve.owner, body), "/issuer", "invalid_url")
}

// The members button and domains (record 0032, items 31 and 57): the Admin API stores
// each domain in lowercase and in the IDNA ASCII form, a connection needs a button or
// a domain, and one domain belongs to one connection of the tenant only (409).
func TestConnectionDomains(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("condom")
	base := "/tenants/" + tid + "/connections"
	with := func(changes map[string]any) map[string]any {
		m := oidcConnection()
		for k, v := range changes {
			m[k] = v
		}
		return m
	}
	domains := func(c map[string]any) []string {
		var out []string
		for _, d := range c["domains"].([]any) {
			out = append(out, d.(string))
		}
		return out
	}

	r := h.do("POST", base, h.owner, with(map[string]any{"button": false, "domains": []string{"Example.COM", "Bücher.example"}}))
	h.expect(r, 201, "")
	first := r.m(t)
	firstID := first["id"].(string)
	if first["button"] != false || !slices.Equal(domains(first), []string{"example.com", "xn--bcher-kva.example"}) {
		t.Fatalf("connection %v", first)
	}
	r = h.do("GET", base+"/"+firstID, h.owner, nil)
	h.expect(r, 200, "")
	if c := r.m(t); c["button"] != false || !slices.Equal(domains(c), []string{"example.com", "xn--bcher-kva.example"}) {
		t.Fatalf("read %v", c)
	}

	// A domain of a different connection gives 409, in each form of the domain, also
	// when that connection is disabled.
	r = h.do("PATCH", base+"/"+firstID, h.owner, map[string]any{"enabled": false}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	for _, d := range []string{"EXAMPLE.com", "xn--bcher-kva.example", "BÜCHER.example"} {
		r = h.do("POST", base, h.owner, with(map[string]any{"domains": []string{"other.example", d}}))
		h.expect(r, 409, "conflict")
	}
	// A subdomain is a different domain.
	r = h.do("POST", base, h.owner, with(map[string]any{"domains": []string{"eu.example.com"}}))
	h.expect(r, 201, "")
	second := r.m(t)
	secondID := second["id"].(string)
	if second["button"] != true {
		t.Fatalf("the default of button: %v", second)
	}
	r = h.do("PATCH", base+"/"+secondID, h.owner, map[string]any{"domains": []string{"eu.example.com", "example.com"}}, "If-Match", `"v1"`)
	h.expect(r, 409, "conflict")
	// The connection keeps its own domains in an update.
	r = h.do("PATCH", base+"/"+secondID, h.owner, map[string]any{"domains": []string{"EU.example.com", "new.example"}}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if c := r.m(t); !slices.Equal(domains(c), []string{"eu.example.com", "new.example"}) {
		t.Fatalf("after the update %v", c)
	}
	// A merge patch with null gives the defaults: no domain, and a button.
	r = h.do("PATCH", base+"/"+secondID, h.owner, map[string]any{"domains": nil}, "If-Match", `"v2"`)
	h.expect(r, 200, "")
	if c := r.m(t); len(domains(c)) != 0 || c["button"] != true {
		t.Fatalf("after the patch to null %v", c)
	}
	// A connection without a button needs a domain.
	expectFieldError(t, h, h.do("PATCH", base+"/"+secondID, h.owner, map[string]any{"button": false}, "If-Match", `"v3"`), "/button", "invalid")
	expectFieldError(t, h, h.do("PATCH", base+"/"+firstID, h.owner, map[string]any{"domains": nil}, "If-Match", `"v2"`), "/button", "invalid")
	r = h.do("PATCH", base+"/"+firstID, h.owner, map[string]any{"button": nil, "domains": nil}, "If-Match", `"v2"`)
	h.expect(r, 200, "")
	if c := r.m(t); len(domains(c)) != 0 || c["button"] != true {
		t.Fatalf("after the patch of the two members to null %v", c)
	}

	// The domains of a different tenant do not count.
	r = h.do("POST", "/tenants/"+h.tenant("condom2")+"/connections", h.owner, with(map[string]any{"domains": []string{"new.example"}}))
	h.expect(r, 201, "")
	r = h.do("POST", base, h.owner, with(map[string]any{"domains": []string{"new.example"}}))
	h.expect(r, 201, "")

	// Two requests at the same time cannot give one domain to two connections.
	const n = 16
	statuses := make(chan int, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses <- h.do("POST", base, h.owner, with(map[string]any{"domains": []string{"race.example"}})).status
		}()
	}
	wg.Wait()
	close(statuses)
	created := 0
	for st := range statuses {
		switch st {
		case 201:
			created++
		case 409:
		default:
			t.Fatalf("status %d", st)
		}
	}
	if created != 1 {
		t.Fatalf("%d connections got the domain race.example", created)
	}
}
