package admin_test

import (
	"context"
	"encoding/json"
	"maps"
	"strconv"
	"testing"

	"github.com/oathid/oathid/ext/email"
	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/internal/admin"
	"github.com/oathid/oathid/module"
)

type nopEmail struct{}

func (nopEmail) Send(context.Context, email.Message) error { return nil }

type nopSMS struct{}

func (nopSMS) Send(context.Context, sms.Message) error { return nil }

// email.test implements email.Sender/v1. Its configuration must have a region.
// sms.test implements sms.Sender/v1 and has no configuration.
func init() {
	module.Register(module.EmailSenderV1, module.Info[email.Sender]{ID: "email.test", CoreAPI: module.CoreAPIv1_1,
		New: func(module.Context) (email.Sender, error) { return nopEmail{}, nil },
		ConfigSchema: json.RawMessage(`{"type": "object", "properties": {"region": {"enum": ["eu", "us"]}},
			"required": ["region"], "additionalProperties": false}`)})
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{ID: "sms.test", CoreAPI: module.CoreAPIv1_1,
		New: func(module.Context) (sms.Sender, error) { return nopSMS{}, nil }})
}

func settingsMember(t *testing.T, r resp, name string) map[string]any {
	t.Helper()
	m, ok := r.m(t)["settings"].(map[string]any)[name].(map[string]any)
	if !ok {
		t.Fatalf("the response has no settings.%s: %s", name, r.body)
	}
	return m
}

func createTenant(h *harness, slug string, settings map[string]any) resp {
	return h.do("POST", "/tenants", h.owner, map[string]any{"slug": slug, "name": slug, "domain": slug + ".example.com", "settings": settings})
}

func patchSettings(h *harness, tid string, settings any) resp {
	r := h.do("GET", "/tenants/"+tid, h.owner, nil)
	return h.do("PATCH", "/tenants/"+tid, h.owner, map[string]any{"settings": settings}, "If-Match", r.header.Get("ETag"))
}

// An unknown module ID in the slots email.sender and sms.provider gives a validation
// error. A module of a different interface also gives an error.
func TestConnectorSlotValidation(t *testing.T) {
	h := newHarness(t)
	for i, c := range []struct {
		name    string
		modules map[string]any
		pointer string
		code    string
	}{
		{"unknown email module", map[string]any{"email.sender": "email.nothere"}, "/settings/modules/email.sender", "not_found"},
		{"unknown SMS module", map[string]any{"sms.provider": "sms.nothere"}, "/settings/modules/sms.provider", "not_found"},
		{"empty SMS module", map[string]any{"sms.provider": ""}, "/settings/modules/sms.provider", "not_found"},
		{"key driver as the email sender", map[string]any{"email.sender": "keys.test"}, "/settings/modules/email.sender", "invalid"},
		{"email sender as the SMS sender", map[string]any{"sms.provider": "email.test"}, "/settings/modules/sms.provider", "invalid"},
		{"SMS sender as the email sender", map[string]any{"email.sender": "sms.test"}, "/settings/modules/email.sender", "invalid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			expectFieldError(t, h, createTenant(h, "bad", map[string]any{"modules": c.modules}), c.pointer, c.code)
			tid := h.tenant("patch-" + strconv.Itoa(i))
			expectFieldError(t, h, patchSettings(h, tid, map[string]any{"modules": c.modules}), c.pointer, c.code)
		})
	}

	// A tenant selects a module for each slot. The response gives each slot with its
	// module. A tenant without a module for sms.provider has no SMS sender.
	r := createTenant(h, "good", map[string]any{
		"modules":       map[string]any{"email.sender": "email.test", "sms.provider": "sms.test"},
		"module_config": map[string]any{"email.sender": map[string]any{"region": "eu"}},
	})
	h.expect(r, 201, "")
	want := map[string]any{"keys.driver": "keys.local", "email.sender": "email.test", "sms.provider": "sms.test"}
	if mods := settingsModules(t, r); !maps.Equal(mods, want) {
		t.Fatalf("modules %v", mods)
	}
	r = h.do("GET", "/tenants/"+h.tenant("plain"), h.owner, nil)
	if mods := settingsModules(t, r); !maps.Equal(mods, map[string]any{"keys.driver": "keys.local", "email.sender": "email.smtp"}) {
		t.Fatalf("modules %v", mods)
	}
	if cfg := settingsMember(t, r, "module_config"); len(cfg) != 0 {
		t.Fatalf("module_config %v", cfg)
	}
}

// The module sms.console writes the codes to the standard output. Thus only the dev
// role accepts it.
func TestSMSConsoleOnlyInDevRole(t *testing.T) {
	h := newHarness(t)
	expectFieldError(t, h, createTenant(h, "serve", map[string]any{"modules": map[string]any{"sms.provider": "sms.console"}}),
		"/settings/modules/sms.provider", "not_permitted")
	expectFieldError(t, h, patchSettings(h, h.tenant("serve"), map[string]any{"modules": map[string]any{"sms.provider": "sms.console"}}),
		"/settings/modules/sms.provider", "not_permitted")

	dev := newHarnessWith(t, func(d *admin.Deps) { d.Dev = true })
	r := createTenant(dev, "dev", map[string]any{"modules": map[string]any{"sms.provider": "sms.console"}})
	dev.expect(r, 201, "")
	if mods := settingsModules(t, r); mods["sms.provider"] != "sms.console" {
		t.Fatalf("modules %v", mods)
	}
}

// The Admin API validates settings.module_config with the configuration schema of
// the module of each slot.
func TestModuleConfigValidation(t *testing.T) {
	h := newHarness(t)
	withEmailTest := func(cfg any) map[string]any {
		s := map[string]any{"modules": map[string]any{"email.sender": "email.test"}}
		if cfg != nil {
			s["module_config"] = map[string]any{"email.sender": cfg}
		}
		return s
	}
	for _, c := range []struct {
		name     string
		settings map[string]any
		pointer  string
		code     string
	}{
		{"no configuration for a module with a necessary member", withEmailTest(nil), "/settings/module_config/email.sender", "invalid"},
		{"value not in the schema", withEmailTest(map[string]any{"region": "mars"}), "/settings/module_config/email.sender/region", "invalid"},
		{"member not in the schema", withEmailTest(map[string]any{"region": "eu", "api_key": "x"}), "/settings/module_config/email.sender", "invalid"},
		{"not an object", withEmailTest([]any{"eu"}), "/settings/module_config/email.sender", "invalid"},
		{"unknown slot", map[string]any{"module_config": map[string]any{"nothere.slot": map[string]any{}}}, "/settings/module_config/nothere.slot", "invalid"},
		{"slot without a module", map[string]any{"module_config": map[string]any{"sms.provider": map[string]any{}}}, "/settings/module_config/sms.provider", "invalid"},
		{"built-in module without a configuration", map[string]any{"module_config": map[string]any{"email.sender": map[string]any{"host": "x"}}}, "/settings/module_config/email.sender", "invalid"},
		{"module without a configuration", map[string]any{"modules": map[string]any{"sms.provider": "sms.test"},
			"module_config": map[string]any{"sms.provider": map[string]any{"region": "eu"}}}, "/settings/module_config/sms.provider", "invalid"},
		// An unknown module gets one error: its configuration gets no check.
		{"unknown module", map[string]any{"modules": map[string]any{"email.sender": "email.nothere"},
			"module_config": map[string]any{"email.sender": map[string]any{"region": "eu"}}}, "/settings/modules/email.sender", "not_found"},
	} {
		t.Run(c.name, func(t *testing.T) {
			expectFieldError(t, h, createTenant(h, "bad", c.settings), c.pointer, c.code)
		})
	}

	// A valid configuration is stored, and each read gives it.
	r := createTenant(h, "good", withEmailTest(map[string]any{"region": "eu"}))
	h.expect(r, 201, "")
	tid := r.m(t)["id"].(string)
	r = h.do("GET", "/tenants/"+tid, h.owner, nil)
	if cfg := settingsMember(t, r, "module_config"); !maps.Equal(cfg["email.sender"].(map[string]any), map[string]any{"region": "eu"}) {
		t.Fatalf("module_config %v", cfg)
	}

	// The same checks apply to a change.
	expectFieldError(t, h, patchSettings(h, tid, map[string]any{"module_config": map[string]any{"email.sender": map[string]any{"region": "mars"}}}),
		"/settings/module_config/email.sender/region", "invalid")
	r = patchSettings(h, tid, map[string]any{"module_config": map[string]any{"email.sender": map[string]any{"region": "us"}}})
	h.expect(r, 200, "")
	if cfg := settingsMember(t, r, "module_config"); !maps.Equal(cfg["email.sender"].(map[string]any), map[string]any{"region": "us"}) {
		t.Fatalf("module_config %v", cfg)
	}
	// A change of the module examines the configuration again: email.smtp has no
	// configuration, thus the change must also remove it.
	expectFieldError(t, h, patchSettings(h, tid, map[string]any{"modules": map[string]any{"email.sender": nil}}),
		"/settings/module_config/email.sender", "invalid")
	// The removal of the configuration makes the configuration of email.test
	// incorrect.
	expectFieldError(t, h, patchSettings(h, tid, map[string]any{"module_config": nil}),
		"/settings/module_config/email.sender", "invalid")
	r = patchSettings(h, tid, map[string]any{"modules": map[string]any{"email.sender": nil}, "module_config": map[string]any{"email.sender": nil}})
	h.expect(r, 200, "")
	if cfg := settingsMember(t, r, "module_config"); len(cfg) != 0 {
		t.Fatalf("module_config %v", cfg)
	}
	if mods := settingsModules(t, r); mods["email.sender"] != "email.smtp" {
		t.Fatalf("modules %v", mods)
	}
}

// The validation does not examine a configuration that does not change. Thus a
// tenant whose module is not in the binary stays editable.
func TestModuleConfigOfModuleNotInBinary(t *testing.T) {
	h := newHarness(t)
	r := createTenant(h, "gone", map[string]any{
		"modules":       map[string]any{"email.sender": "email.test"},
		"module_config": map[string]any{"email.sender": map[string]any{"region": "eu"}},
	})
	h.expect(r, 201, "")
	tid := r.m(t)["id"].(string)
	if _, err := h.s.Pool().Exec(context.Background(),
		`UPDATE tenants SET settings = jsonb_set(settings, '{modules,email.sender}', '"email.gone"') WHERE id = $1`, tid); err != nil {
		t.Fatal(err)
	}
	h.expect(patchSettings(h, tid, map[string]any{"code_ttl_seconds": 300}), 200, "")
	h.expect(patchSettings(h, tid, map[string]any{"module_config": map[string]any{"email.sender": map[string]any{"region": "eu"}}}), 200, "")
	expectFieldError(t, h, patchSettings(h, tid, map[string]any{"module_config": map[string]any{"email.sender": map[string]any{"region": "us"}}}),
		"/settings/module_config/email.sender", "not_found")
	// The removal of the configuration needs no check.
	h.expect(patchSettings(h, tid, map[string]any{"module_config": nil}), 200, "")
}
