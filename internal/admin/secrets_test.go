package admin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/internal/admin"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/modaccess"
	"github.com/oathid/oathid/module"
)

// sms.test_secret implements sms.Sender/v1. Its configuration names a tenant secret
// in the member auth_token.
func init() {
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{ID: "sms.test_secret", CoreAPI: module.CoreAPIv1_2,
		Name: "Test gateway", Hosts: []string{"sms.example.com"}, PII: []string{"traits.name"},
		New: func(module.Context) (sms.Sender, error) { return nopSMS{}, nil },
		ConfigSchema: json.RawMessage(`{"type": "object", "properties": {"account": {"type": "string"},
			"auth_token": {"type": "string", "x-oathid-secret": true}}, "additionalProperties": false}`)})
}

// testSecret is a secret value of the tests. No response, audit event or log may
// contain it.
const testSecret = "test-only-secret-value-2f9a"

// TestTenantSecrets examines the secrets of a tenant: put makes or replaces a
// secret, the list gives the names and the times, and delete removes a secret. No
// response and no audit event has a value. The store keeps the value encrypted with
// the tenant ID and the name as additional data.
func TestTenantSecrets(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("secrets")
	base := "/tenants/" + tid + "/secrets"
	var bodies [][]byte

	r := h.do("PUT", base+"/sms_api_token", h.owner, map[string]any{"value": testSecret})
	h.expect(r, 200, "")
	bodies = append(bodies, r.body)
	first := r.m(t)
	if got := slices.Sorted(maps.Keys(first)); !slices.Equal(got, []string{"created_at", "name", "updated_at"}) || first["name"] != "sms_api_token" {
		t.Fatalf("put: %s", r.body)
	}
	s, err := h.s.Q().GetTenantSecret(context.Background(), tid, "sms_api_token")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(s.ValueEnc, []byte(testSecret)) {
		t.Fatal("the store has the value without encryption")
	}
	if v, err := modaccess.OpenSecret(h.km.MasterKey(), tid, "sms_api_token", s.ValueEnc); err != nil || v != testSecret {
		t.Fatalf("decrypt: %q %v", v, err)
	}
	if _, err := modaccess.OpenSecret(h.km.MasterKey(), tid, "other", s.ValueEnc); err == nil {
		t.Fatal("the value decrypts with a different name")
	}

	// A second put replaces the value and keeps the creation time.
	r = h.do("PUT", base+"/sms_api_token", h.owner, map[string]any{"value": testSecret + "-2"})
	h.expect(r, 200, "")
	bodies = append(bodies, r.body)
	if m := r.m(t); m["created_at"] != first["created_at"] || m["updated_at"] == first["updated_at"] {
		t.Fatalf("replace: %s, first %v", r.body, first)
	}
	s, _ = h.s.Q().GetTenantSecret(context.Background(), tid, "sms_api_token")
	if v, err := modaccess.OpenSecret(h.km.MasterKey(), tid, "sms_api_token", s.ValueEnc); err != nil || v != testSecret+"-2" {
		t.Fatalf("decrypt after the replace: %q %v", v, err)
	}

	// A tenant admin puts; an auditor lists. The list is in the byte order of the
	// names, with pages.
	tenantAdmin, _ := h.key(admin.RoleTenantAdmin, []string{tid})
	auditor, _ := h.key("auditor", []string{tid})
	for _, name := range []string{"b.token", "a-token", "a_token"} {
		r := h.do("PUT", base+"/"+name, tenantAdmin, map[string]any{"value": testSecret})
		h.expect(r, 200, "")
		bodies = append(bodies, r.body)
	}
	var names []string
	cursor := ""
	for range 10 {
		r := h.do("GET", base+"?limit=2"+cursor, auditor, nil)
		h.expect(r, 200, "")
		bodies = append(bodies, r.body)
		var page struct {
			Data       []map[string]any `json:"data"`
			NextCursor *string          `json:"next_cursor"`
		}
		r.decode(t, &page)
		for _, item := range page.Data {
			if got := slices.Sorted(maps.Keys(item)); !slices.Equal(got, []string{"created_at", "name", "updated_at"}) {
				t.Fatalf("list item %v", item)
			}
			names = append(names, item["name"].(string))
		}
		if page.NextCursor == nil {
			break
		}
		cursor = "&cursor=" + *page.NextCursor
	}
	if want := []string{"a-token", "a_token", "b.token", "sms_api_token"}; !slices.Equal(names, want) {
		t.Fatalf("names %v, want %v", names, want)
	}
	// A different tenant has no secrets.
	other := h.tenant("other")
	r = h.do("GET", "/tenants/"+other+"/secrets", h.owner, nil)
	h.expect(r, 200, "")
	if strings.TrimSpace(string(r.body)) != `{"data":[],"next_cursor":null}` {
		t.Fatalf("the other tenant: %s", r.body)
	}

	// Delete removes a secret. A second delete gets not_found.
	h.expect(h.do("DELETE", base+"/a-token", h.owner, nil), 204, "")
	h.expect(h.do("DELETE", base+"/a-token", h.owner, nil), 404, "not_found")
	if _, err := h.s.Q().GetTenantSecret(context.Background(), tid, "a-token"); err == nil {
		t.Fatal("the secret is in the store after the delete")
	}

	// The audit events of the changes, without a value.
	p := h.audit("/tenants/"+tid+"/audit-events?limit=200", h.owner)
	var got []string
	for _, e := range p.Data {
		if strings.HasPrefix(e.Action, "secret.") {
			got = append(got, e.Action+" "+e.Target.Type+" "+str(e.Target.ID))
			if len(e.Details) != 0 {
				t.Errorf("%s has details %v", e.Action, e.Details)
			}
		}
	}
	want := []string{"secret.deleted secret a-token", "secret.created secret a_token", "secret.created secret a-token",
		"secret.created secret b.token", "secret.updated secret sms_api_token", "secret.created secret sms_api_token"}
	if !slices.Equal(got, want) {
		t.Fatalf("audit events %v, want %v", got, want)
	}
	all := h.do("GET", "/tenants/"+tid+"/audit-events?limit=200", h.owner, nil)
	for _, b := range append(bodies, all.body) {
		if bytes.Contains(b, []byte(testSecret)) {
			t.Fatalf("a response has the value: %s", b)
		}
	}
}

// The Admin API refuses an incorrect name and an incorrect value of a secret.
func TestTenantSecretValidation(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("validation")
	base := "/tenants/" + tid + "/secrets/"
	for _, c := range []struct {
		name, path string
		body       any
		pointer    string
		code       string
	}{
		{"uppercase name", "Token", map[string]any{"value": "v"}, "/name", "invalid"},
		{"name starts with a digit", "1token", map[string]any{"value": "v"}, "/name", "invalid"},
		{"name too long", "t" + strings.Repeat("a", 63), map[string]any{"value": "v"}, "/name", "invalid"},
		{"name with a colon", "a:b", map[string]any{"value": "v"}, "/name", "invalid"},
		{"no value", "token", map[string]any{}, "/value", "required"},
		{"null value", "token", map[string]any{"value": nil}, "/value", "required"},
		{"number value", "token", map[string]any{"value": 1}, "/value", "invalid_type"},
		{"value too long", "token", map[string]any{"value": strings.Repeat("v", 8193)}, "/value", "too_long"},
		{"value too long in bytes", "token", map[string]any{"value": strings.Repeat("é", 4097)}, "/value", "too_long"},
	} {
		t.Run(c.name, func(t *testing.T) {
			expectFieldError(t, h, h.do("PUT", base+c.path, h.owner, c.body), c.pointer, c.code)
		})
	}
	h.expect(h.do("PUT", base+"token", h.owner, `["v"]`), 400, "validation_failed")
	// The maximum length and the longest name.
	name := "t" + strings.Repeat("a", 62)
	h.expect(h.do("PUT", base+name, h.owner, map[string]any{"value": strings.Repeat("v", 8192)}), 200, "")
	h.expect(h.do("DELETE", base+"Token", h.owner, nil), 404, "not_found")
	if n := len(h.do("GET", "/tenants/"+tid+"/secrets", h.owner, nil).m(t)["data"].([]any)); n != 1 {
		t.Fatalf("%d secrets, want 1", n)
	}
}

// A secret that a module configuration names cannot be deleted. The value of a
// member with "x-oathid-secret": true must be a secret name.
func TestSecretInModuleConfig(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("named")
	h.expect(h.do("PUT", "/tenants/"+tid+"/secrets/gw_token", h.owner, map[string]any{"value": testSecret}), 200, "")

	// A secret value in the configuration is not a name.
	r := patchSettings(h, tid, map[string]any{"modules": map[string]any{"sms.provider": "sms.test_secret"},
		"module_config": map[string]any{"sms.provider": map[string]any{"auth_token": "Bearer " + testSecret}}})
	expectFieldError(t, h, r, "/settings/module_config/sms.provider/auth_token", "invalid")
	if bytes.Contains(r.body, []byte(testSecret)) {
		t.Fatalf("the problem has the value: %s", r.body)
	}
	h.expect(patchSettings(h, tid, map[string]any{"modules": map[string]any{"sms.provider": "sms.test_secret"},
		"module_config": map[string]any{"sms.provider": map[string]any{"account": "acme", "auth_token": "gw_token"}}}), 200, "")

	r = h.do("DELETE", "/tenants/"+tid+"/secrets/gw_token", h.owner, nil)
	h.expect(r, 409, "conflict")
	if !strings.Contains(string(r.body), "sms.provider") {
		t.Fatalf("the problem does not name the slot: %s", r.body)
	}
	if _, err := h.s.Q().GetTenantSecret(context.Background(), tid, "gw_token"); err != nil {
		t.Fatalf("the secret is not in the store after the conflict: %v", err)
	}
	// A member that is not a secret member does not name a secret.
	h.expect(h.do("PUT", "/tenants/"+tid+"/secrets/acme", h.owner, map[string]any{"value": testSecret}), 200, "")
	h.expect(h.do("DELETE", "/tenants/"+tid+"/secrets/acme", h.owner, nil), 204, "")

	// After the removal of the name from the configuration, the delete passes. The
	// merge patch removes the member with null.
	h.expect(patchSettings(h, tid, map[string]any{"module_config": map[string]any{"sms.provider": map[string]any{"auth_token": nil}}}), 200, "")
	h.expect(h.do("DELETE", "/tenants/"+tid+"/secrets/gw_token", h.owner, nil), 204, "")
}

// GET /modules gives the modules of the binary with the data of record 0032, item
// 63, without a configuration value and without a secret.
func TestModuleCatalog(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("catalog")
	h.expect(patchSettings(h, tid, map[string]any{"modules": map[string]any{"sms.provider": "sms.test_secret"},
		"module_config": map[string]any{"sms.provider": map[string]any{"account": "acme-account", "auth_token": "gw_token"}}}), 200, "")
	auditor, _ := h.key("auditor", []string{tid})

	type item struct {
		ID           string          `json:"id"`
		Slot         *string         `json:"slot"`
		Name         string          `json:"name"`
		Interface    string          `json:"interface"`
		BuiltIn      bool            `json:"built_in"`
		Permitted    bool            `json:"permitted"`
		ConfigSchema json.RawMessage `json:"config_schema"`
	}
	read := func(h *harness, key string) map[string]item {
		t.Helper()
		r := h.do("GET", "/modules", key, nil)
		h.expect(r, 200, "")
		if bytes.Contains(r.body, []byte("acme-account")) || bytes.Contains(r.body, []byte("gw_token")) {
			t.Fatalf("the list has a configuration value: %s", r.body)
		}
		var raw struct {
			Data       []map[string]json.RawMessage `json:"data"`
			NextCursor *string                      `json:"next_cursor"`
		}
		r.decode(t, &raw)
		if raw.NextCursor != nil {
			t.Fatalf("next_cursor %v", *raw.NextCursor)
		}
		out := map[string]item{}
		var ids []string
		for _, m := range raw.Data {
			if got := slices.Sorted(maps.Keys(m)); !slices.Equal(got, []string{"built_in", "config_schema", "id", "interface", "name", "permitted", "slot"}) {
				t.Fatalf("members %v", got)
			}
			b, _ := json.Marshal(m)
			var it item
			if err := json.Unmarshal(b, &it); err != nil {
				t.Fatal(err)
			}
			out[it.ID] = it
			ids = append(ids, it.ID)
		}
		if !slices.IsSorted(ids) || len(ids) != len(module.List()) {
			t.Fatalf("ids %v", ids)
		}
		return out
	}
	slot := func(s *string) string {
		if s == nil {
			return "null"
		}
		return *s
	}
	got := read(h, auditor)
	for id, want := range map[string]string{
		"keys.local":      "keys.driver|Local (master key)|keys.Driver/v1|true|true|null",
		"email.smtp":      "email.sender|SMTP|email.Sender/v1|true|true|null",
		"sms.console":     "sms.provider|Console (dev role)|sms.Sender/v1|false|false|null",
		"sms.test":        "sms.provider|sms.test|sms.Sender/v1|false|true|null",
		"audit.test":      "null|audit.test|audit.Sink/v1|false|true|null",
		"sms.test_secret": "sms.provider|Test gateway|sms.Sender/v1|false|true|schema",
	} {
		it, ok := got[id]
		if !ok {
			t.Errorf("the list has no %s", id)
			continue
		}
		schema := "null"
		if string(it.ConfigSchema) != "null" && len(it.ConfigSchema) > 0 {
			schema = "schema"
		}
		line := strings.Join([]string{slot(it.Slot), it.Name, it.Interface, boolText(it.BuiltIn), boolText(it.Permitted), schema}, "|")
		if line != want {
			t.Errorf("%s: %s, want %s", id, line, want)
		}
	}
	var schema map[string]any
	if err := json.Unmarshal(got["sms.test_secret"].ConfigSchema, &schema); err != nil {
		t.Fatal(err)
	}
	if token, _ := schema["properties"].(map[string]any)["auth_token"].(map[string]any); token["x-oathid-secret"] != true {
		t.Fatalf("config_schema %s", got["sms.test_secret"].ConfigSchema)
	}

	// In the dev role, the deployment permits sms.console.
	dev := newHarnessWith(t, func(d *admin.Deps) { d.Dev = true })
	if it := read(dev, dev.owner)[connectors.SMSConsole]; !it.Permitted {
		t.Fatalf("dev role: %+v", it)
	}
}

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
