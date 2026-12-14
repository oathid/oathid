package admin_test

import (
	"context"
	"maps"
	"testing"

	"github.com/oathid/oathid/ext/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/keys/keystest"
	"github.com/oathid/oathid/module"
)

// memDriver is a test module that implements keys.Driver/v1, with the ID keys.test.
var memDriver = keystest.Register("keys.test")

type nopSink struct{}

func (nopSink) Send(context.Context, []audit.Event) error { return nil }

// audit.test implements audit.Sink/v1, not the interface of the slot keys.driver.
func init() {
	module.Register(module.AuditSinkV1, module.Info[audit.Sink]{ID: "audit.test", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (audit.Sink, error) { return nopSink{}, nil }})
}

func settingsModules(t *testing.T, r resp) map[string]any {
	t.Helper()
	mods, _ := r.m(t)["settings"].(map[string]any)["modules"].(map[string]any)
	return mods
}

func expectFieldError(t *testing.T, h *harness, r resp, pointer, code string) {
	t.Helper()
	h.expect(r, 400, "validation_failed")
	var p httpx.Problem
	r.decode(t, &p)
	if len(p.Errors) != 1 || p.Errors[0].Pointer != pointer || p.Errors[0].Code != code || p.Errors[0].Detail == "" {
		t.Fatalf("errors %+v, want %s %s", p.Errors, pointer, code)
	}
}

// A tenant selects the test module for the slot keys.driver by its ID. The module
// makes the keys of the tenant and signs its tokens.
func TestTenantSelectsModule(t *testing.T) {
	h := newHarness(t)
	made := memDriver.Generated.Load()
	r := h.do("POST", "/tenants", h.owner, map[string]any{"slug": "hsm", "name": "HSM", "domain": "hsm.example.com",
		"settings": map[string]any{"modules": map[string]any{"keys.driver": "keys.test"}}})
	h.expect(r, 201, "")
	if mods := settingsModules(t, r); !maps.Equal(mods, map[string]any{"keys.driver": "keys.test", "email.sender": "email.smtp"}) {
		t.Fatalf("modules %v", mods)
	}
	tid := r.m(t)["id"].(string)
	if n := memDriver.Generated.Load() - made; n != 4 {
		t.Fatalf("the module made %d keys, want 4", n)
	}
	signed := memDriver.Signatures.Load()
	if _, err := h.km.Sign(context.Background(), tid, keys.DefaultAlg, "JWT", map[string]any{"sub": "idn_1"}); err != nil {
		t.Fatal(err)
	}
	if memDriver.Signatures.Load() != signed+1 {
		t.Fatal("the module did not sign the token")
	}
	r = h.do("GET", "/tenants/"+tid, h.owner, nil)
	h.expect(r, 200, "")
	if mods := settingsModules(t, r); !maps.Equal(mods, map[string]any{"keys.driver": "keys.test", "email.sender": "email.smtp"}) {
		t.Fatalf("modules %v", mods)
	}

	// A tenant without the setting shows the built-in module of each slot.
	local := h.tenant("local")
	r = h.do("GET", "/tenants/"+local, h.owner, nil)
	if mods := settingsModules(t, r); !maps.Equal(mods, map[string]any{"keys.driver": "keys.local", "email.sender": "email.smtp"}) {
		t.Fatalf("modules %v", mods)
	}
	if memDriver.Generated.Load()-made != 4 {
		t.Fatal("the module made keys for a tenant without the setting")
	}
}

// The Admin API refuses an unknown slot, an unknown module ID, and a module that does
// not implement the interface of the slot.
func TestTenantModuleValidation(t *testing.T) {
	h := newHarness(t)
	for _, c := range []struct {
		name    string
		modules map[string]any
		pointer string
		code    string
	}{
		{"unknown module", map[string]any{"keys.driver": "keys.nothere"}, "/settings/modules/keys.driver", "not_found"},
		{"empty module ID", map[string]any{"keys.driver": ""}, "/settings/modules/keys.driver", "not_found"},
		{"wrong interface", map[string]any{"keys.driver": "audit.test"}, "/settings/modules/keys.driver", "invalid"},
		{"unknown slot", map[string]any{"email/sender": "keys.test"}, "/settings/modules/email~1sender", "invalid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := h.do("POST", "/tenants", h.owner, map[string]any{"slug": "bad", "name": "Bad", "domain": "bad.example.com",
				"settings": map[string]any{"modules": c.modules}})
			expectFieldError(t, h, r, c.pointer, c.code)
		})
	}

	// The same checks apply to a change of the tenant.
	tid := h.tenant("patch")
	r := h.do("GET", "/tenants/"+tid, h.owner, nil)
	r = h.do("PATCH", "/tenants/"+tid, h.owner, map[string]any{"settings": map[string]any{"modules": map[string]any{"keys.driver": "audit.test"}}},
		"If-Match", r.header.Get("ETag"))
	expectFieldError(t, h, r, "/settings/modules/keys.driver", "invalid")
}

// The keys of a tenant stay in the driver that made them. Thus the Admin API refuses
// a change of the key driver of a tenant. The ID of the same driver is not a change.
func TestTenantKeyDriverDoesNotChange(t *testing.T) {
	h := newHarness(t)
	patch := func(tid string, modules any) resp {
		t.Helper()
		r := h.do("GET", "/tenants/"+tid, h.owner, nil)
		return h.do("PATCH", "/tenants/"+tid, h.owner, map[string]any{"settings": map[string]any{"modules": modules}},
			"If-Match", r.header.Get("ETag"))
	}

	local := h.tenant("local")
	expectFieldError(t, h, patch(local, map[string]any{"keys.driver": "keys.test", "email.sender": "email.smtp"}), "/settings/modules/keys.driver", "not_permitted")
	r := patch(local, map[string]any{"keys.driver": "keys.local", "email.sender": "email.smtp"})
	h.expect(r, 200, "")
	if mods := settingsModules(t, r); !maps.Equal(mods, map[string]any{"keys.driver": "keys.local", "email.sender": "email.smtp"}) {
		t.Fatalf("modules %v", mods)
	}

	r = h.do("POST", "/tenants", h.owner, map[string]any{"slug": "hsm", "name": "HSM", "domain": "hsm.example.com",
		"settings": map[string]any{"modules": map[string]any{"keys.driver": "keys.test"}}})
	h.expect(r, 201, "")
	hsm := r.m(t)["id"].(string)
	expectFieldError(t, h, patch(hsm, map[string]any{"keys.driver": "keys.local", "email.sender": "email.smtp"}), "/settings/modules/keys.driver", "not_permitted")
	// A merge patch with null removes the value: the built-in driver is a change.
	expectFieldError(t, h, patch(hsm, map[string]any{"keys.driver": nil}), "/settings/modules/keys.driver", "not_permitted")
	expectFieldError(t, h, patch(hsm, nil), "/settings/modules/keys.driver", "not_permitted")
	h.expect(patch(hsm, map[string]any{"keys.driver": "keys.test", "email.sender": "email.smtp"}), 200, "")
	// A change of a different setting keeps the driver.
	r = h.do("GET", "/tenants/"+hsm, h.owner, nil)
	r = h.do("PATCH", "/tenants/"+hsm, h.owner, map[string]any{"settings": map[string]any{"code_ttl_seconds": 300}},
		"If-Match", r.header.Get("ETag"))
	h.expect(r, 200, "")
	if mods := settingsModules(t, r); !maps.Equal(mods, map[string]any{"keys.driver": "keys.test", "email.sender": "email.smtp"}) {
		t.Fatalf("modules %v", mods)
	}
}

// The validation does not examine a module that does not change. Thus a tenant whose
// module is not in the binary stays editable.
func TestTenantWithModuleNotInBinaryStaysEditable(t *testing.T) {
	h := newHarness(t)
	r := h.do("POST", "/tenants", h.owner, map[string]any{"slug": "gone", "name": "Gone", "domain": "gone.example.com",
		"settings": map[string]any{"modules": map[string]any{"keys.driver": "keys.test"}}})
	h.expect(r, 201, "")
	tid := r.m(t)["id"].(string)
	if _, err := h.s.Pool().Exec(context.Background(),
		`UPDATE tenants SET settings = jsonb_set(settings, '{modules}', '{"keys.driver": "keys.gone"}') WHERE id = $1`, tid); err != nil {
		t.Fatal(err)
	}
	for _, body := range []map[string]any{
		{"name": "Gone 2"},
		{"settings": map[string]any{"modules": map[string]any{"keys.driver": "keys.gone"}}},
	} {
		r = h.do("GET", "/tenants/"+tid, h.owner, nil)
		r = h.do("PATCH", "/tenants/"+tid, h.owner, body, "If-Match", r.header.Get("ETag"))
		h.expect(r, 200, "")
	}
	// A new module ID gets the check.
	r = h.do("GET", "/tenants/"+tid, h.owner, nil)
	r = h.do("PATCH", "/tenants/"+tid, h.owner, map[string]any{"settings": map[string]any{"modules": map[string]any{"keys.driver": "keys.other"}}},
		"If-Match", r.header.Get("ETag"))
	expectFieldError(t, h, r, "/settings/modules/keys.driver", "not_found")
}
