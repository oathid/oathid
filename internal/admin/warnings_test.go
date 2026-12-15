package admin_test

import (
	"encoding/json"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/oathid/oathid/internal/admin"
)

// fakeIntel tells if a list of breached passwords is loaded.
type fakeIntel struct{ breached atomic.Bool }

func (f *fakeIntel) Loaded(typ string) bool { return typ == "breached_passwords" && f.breached.Load() }

// TestTenantWarnings: a flow definition of the tenant has the method password, and no
// list of breached passwords is loaded. Then the read of one tenant gives
// breached_passwords_missing. The other tenant responses have no member warnings.
func TestTenantWarnings(t *testing.T) {
	intel := &fakeIntel{}
	h := newHarnessWith(t, func(d *admin.Deps) { d.Intel = intel })
	tid := h.tenant("warnings")
	other := h.tenant("nowarnings")
	warnings := func(id string) []string {
		t.Helper()
		r := h.do("GET", "/tenants/"+id, h.owner, nil)
		h.expect(r, 200, "")
		var out struct {
			Warnings *[]string `json:"warnings"`
		}
		if err := json.Unmarshal(r.body, &out); err != nil {
			t.Fatal(err)
		}
		if out.Warnings == nil {
			t.Fatalf("the read has no warnings: %s", r.body)
		}
		return *out.Warnings
	}
	missing := []string{"breached_passwords_missing"}
	// The default methods have no password.
	if got := warnings(tid); len(got) != 0 {
		t.Fatalf("default: %v", got)
	}
	base := "/tenants/" + tid + "/flow-definitions/"
	h.expect(h.do("PUT", base+"registration", h.owner, map[string]any{"enabled": true, "methods": []string{"email_code", "password"}},
		"If-Match", `"v0"`), 200, "")
	if got := warnings(tid); !slices.Equal(got, missing) {
		t.Fatalf("registration with password: %v", got)
	}
	// The warning is for the tenant with the method only.
	if got := warnings(other); len(got) != 0 {
		t.Fatalf("other tenant: %v", got)
	}
	h.expect(h.do("PUT", base+"registration", h.owner, map[string]any{"enabled": true, "methods": []string{"email_code"}},
		"If-Match", `"v1"`), 200, "")
	h.expect(h.do("PUT", base+"sign_in", h.owner, map[string]any{"enabled": true, "methods": []string{"password"}},
		"If-Match", `"v0"`), 200, "")
	if got := warnings(tid); !slices.Equal(got, missing) {
		t.Fatalf("sign_in with password: %v", got)
	}
	// Only the read of one tenant has the member.
	for _, r := range []resp{
		h.do("GET", "/tenants", h.owner, nil),
		h.do("PATCH", "/tenants/"+tid, h.owner, map[string]any{"name": "Changed"}, "If-Match", `"v1"`),
	} {
		h.expect(r, 200, "")
		var out map[string]any
		if err := json.Unmarshal(r.body, &out); err != nil {
			t.Fatal(err)
		}
		if _, ok := out["warnings"]; ok {
			t.Fatalf("the response has warnings: %s", r.body)
		}
		if items, ok := out["data"].([]any); ok {
			if len(items) != 2 {
				t.Fatalf("list: %s", r.body)
			}
			for _, it := range items {
				if _, ok := it.(map[string]any)["warnings"]; ok {
					t.Fatalf("the list has warnings: %s", r.body)
				}
			}
		}
	}
	// A loaded list removes the warning.
	intel.breached.Store(true)
	if got := warnings(tid); len(got) != 0 {
		t.Fatalf("with a list: %v", got)
	}
}
