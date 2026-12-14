package admin_test

import (
	"slices"
	"testing"
)

func TestRecoveryFlowDefinition(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("recfd")
	base := "/tenants/" + tid + "/flow-definitions/recovery"
	r := h.do("GET", base, h.owner, nil)
	h.expect(r, 200, "")
	got := r.m(t)
	var methods []string
	for _, m := range got["methods"].([]any) {
		methods = append(methods, m.(string))
	}
	if got["type"] != "recovery" || got["enabled"] != true || !slices.Equal(methods, []string{"email_code", "recovery_code"}) {
		t.Fatalf("default: %s", r.body)
	}
	for _, bad := range [][]string{{"passkey"}, {"totp"}, {"email_code", "email_code"}} {
		h.expect(h.do("PUT", base, h.owner, map[string]any{"enabled": true, "methods": bad}, "If-Match", `"v0"`),
			400, "validation_failed")
	}
	r = h.do("PUT", base, h.owner, map[string]any{"enabled": true, "methods": []string{"recovery_code"}}, "If-Match", `"v0"`)
	h.expect(r, 200, "")
	if m := r.m(t)["methods"].([]any); len(m) != 1 || m[0] != "recovery_code" {
		t.Fatalf("after the change: %s", r.body)
	}
	// The other flow types do not accept recovery_code.
	h.expect(h.do("PUT", "/tenants/"+tid+"/flow-definitions/sign_in", h.owner,
		map[string]any{"enabled": true, "methods": []string{"recovery_code"}}, "If-Match", `"v0"`), 400, "validation_failed")
}
