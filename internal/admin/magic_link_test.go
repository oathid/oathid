package admin_test

import (
	"slices"
	"testing"
)

// TestMagicLinkMethod: the sign_in and registration flows accept the method
// magic_link. The verification, recovery and settings flows refuse it.
func TestMagicLinkMethod(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("links")
	base := "/tenants/" + tid + "/flow-definitions/"
	for _, typ := range []string{"sign_in", "registration"} {
		r := h.do("PUT", base+typ, h.owner, map[string]any{"enabled": true, "methods": []string{"email_code", "magic_link"}}, "If-Match", `"v0"`)
		h.expect(r, 200, "")
		var methods []string
		for _, m := range r.m(t)["methods"].([]any) {
			methods = append(methods, m.(string))
		}
		if !slices.Equal(methods, []string{"email_code", "magic_link"}) {
			t.Fatalf("%s: %s", typ, r.body)
		}
	}
	for _, typ := range []string{"verification", "recovery", "settings"} {
		h.expect(h.do("PUT", base+typ, h.owner, map[string]any{"enabled": true, "methods": []string{"magic_link"}}, "If-Match", `"v0"`),
			400, "validation_failed")
	}
}
