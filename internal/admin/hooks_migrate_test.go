package admin_test

import (
	"context"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/admin"
)

// The request of the migrate_credential hook contains a password: its URL must use
// https (admin.yaml, HookSettings). Only the dev role accepts an http URL, for local
// tests. The other hooks keep the http URLs. A read gives the hook without its secret.
func TestTenantSettingsMigrateCredentialHook(t *testing.T) {
	const secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	hook := func(url string) map[string]any {
		return map[string]any{"settings": map[string]any{"hooks": map[string]any{
			"migrate_credential": map[string]any{"url": url, "secret": secret, "failure_policy": "fail_open"},
		}}}
	}
	h := newHarness(t)
	tid := h.tenant("migrate")
	for _, url := range []string{"http://legacy.example.com/migrate", "HTTPS://legacy.example.com/migrate", "ftp://legacy.example.com"} {
		r := h.do("PATCH", "/tenants/"+tid, h.owner, hook(url), "If-Match", `"v1"`)
		h.expect(r, 400, "validation_failed")
		if !strings.Contains(string(r.body), "/settings/hooks/migrate_credential/url") {
			t.Fatalf("%s: errors %s", url, r.body)
		}
	}
	// A different hook keeps the http URL.
	h.expect(h.do("PATCH", "/tenants/"+tid, h.owner, map[string]any{"settings": map[string]any{"hooks": map[string]any{
		"before_registration": map[string]any{"url": "http://hooks.example.com/r", "secret": secret},
	}}}, "If-Match", `"v1"`), 200, "")
	r := h.do("PATCH", "/tenants/"+tid, h.owner, hook("https://legacy.example.com/migrate"), "If-Match", `"v2"`)
	h.expect(r, 200, "")
	hooks := r.m(t)["settings"].(map[string]any)["hooks"].(map[string]any)
	mc, _ := hooks["migrate_credential"].(map[string]any)
	if mc["url"] != "https://legacy.example.com/migrate" || mc["failure_policy"] != "fail_open" || mc["timeout_ms"] != float64(2000) {
		t.Fatalf("hook %v", hooks)
	}
	if strings.Contains(string(r.body), "secret") {
		t.Fatalf("the response shows a hook secret: %s", r.body)
	}
	tn, err := h.s.Q().GetTenant(context.Background(), tid)
	if err != nil || tn.Settings.Hooks.MigrateCredential == nil || tn.Settings.Hooks.MigrateCredential.Secret != secret {
		t.Fatalf("stored hook %+v %v", tn.Settings.Hooks, err)
	}
	// A merge patch cannot change the URL to http.
	h.expect(h.do("PATCH", "/tenants/"+tid, h.owner, `{"settings":{"hooks":{"migrate_credential":{"url":"http://legacy.example.com/migrate"}}}}`,
		"If-Match", `"v3"`), 400, "validation_failed")

	// The dev role accepts an http URL.
	dev := newHarnessWith(t, func(d *admin.Deps) { d.Dev = true })
	tid = dev.tenant("migrate-dev")
	dev.expect(dev.do("PATCH", "/tenants/"+tid, dev.owner, hook("http://127.0.0.1:9000/migrate"), "If-Match", `"v1"`), 200, "")
}
