package admin_test

import (
	"testing"
)

// TestFlowDefinitionProfileStep makes sure that the flow definitions of sign_in and
// registration have the member profile_step (default missing_traits), and that the
// other flow types refuse it (record 0032, item 28).
func TestFlowDefinitionProfileStep(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("profilestep")
	base := "/tenants/" + tid + "/flow-definitions/"
	put := func(ft string, body map[string]any) resp {
		t.Helper()
		r := h.do("GET", base+ft, h.owner, nil)
		return h.do("PUT", base+ft, h.owner, body, "If-Match", r.header.Get("ETag"))
	}
	for _, ft := range []string{"sign_in", "registration"} {
		r := h.do("GET", base+ft, h.owner, nil)
		h.expect(r, 200, "")
		if r.m(t)["profile_step"] != "missing_traits" {
			t.Fatalf("%s: default %s", ft, r.body)
		}
		r = put(ft, map[string]any{"enabled": true, "methods": []string{"email_code"}, "profile_step": "registration"})
		h.expect(r, 200, "")
		if r.m(t)["profile_step"] != "registration" {
			t.Fatalf("%s: %s", ft, r.body)
		}
		r = h.do("GET", base+ft, h.owner, nil)
		if r.m(t)["profile_step"] != "registration" {
			t.Fatalf("%s: read %s", ft, r.body)
		}
		// A definition without the member gets the default value.
		r = put(ft, map[string]any{"enabled": true, "methods": []string{"email_code"}})
		h.expect(r, 200, "")
		if r.m(t)["profile_step"] != "missing_traits" {
			t.Fatalf("%s: without the member %s", ft, r.body)
		}
		expectFieldError(t, h, put(ft, map[string]any{"enabled": true, "methods": []string{"email_code"}, "profile_step": "always"}),
			"/profile_step", "invalid_enum")
	}
	for _, ft := range []string{"verification", "recovery", "settings"} {
		r := h.do("GET", base+ft, h.owner, nil)
		h.expect(r, 200, "")
		if _, found := r.m(t)["profile_step"]; found {
			t.Fatalf("%s: %s", ft, r.body)
		}
		methods := []string{"email_code"}
		if ft == "settings" {
			methods = []string{"passkey"}
		}
		expectFieldError(t, h, put(ft, map[string]any{"enabled": true, "methods": methods, "profile_step": "missing_traits"}),
			"/profile_step", "not_permitted")
	}
}

// TestFlowDefinitionProfileSchema makes sure that the Admin API refuses a sign_in or
// registration flow definition whose identity schema has a necessary trait of the
// type object or array: the profile step cannot show it (record 0032, item 57).
func TestFlowDefinitionProfileSchema(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("profileschema")
	base := "/tenants/" + tid + "/flow-definitions/"
	put := func(ft string, body map[string]any) resp {
		t.Helper()
		r := h.do("GET", base+ft, h.owner, nil)
		return h.do("PUT", base+ft, h.owner, body, "If-Match", r.header.Get("ETag"))
	}
	email := map[string]any{"type": "string", "x-oathid": map[string]any{"identifier": "email"}}
	for id, schema := range map[string]map[string]any{
		"sch_object": {"type": "object", "properties": map[string]any{"email": email, "address": map[string]any{"type": "object"}},
			"required": []string{"email", "address"}},
		"sch_array": {"type": "object", "properties": map[string]any{"email": email, "tags": map[string]any{"type": "array"}},
			"required": []string{"email", "tags"}},
		"sch_optional": {"type": "object", "properties": map[string]any{"email": email, "address": map[string]any{"type": "object"},
			"age": map[string]any{"type": "integer"}, "newsletter": map[string]any{"type": "boolean"}},
			"required": []string{"email", "age", "newsletter"}},
	} {
		h.expect(h.do("POST", "/tenants/"+tid+"/schemas", h.owner, map[string]any{"id": id, "name": id, "schema": schema}), 201, "")
	}
	for _, ft := range []string{"sign_in", "registration"} {
		for _, id := range []string{"sch_object", "sch_array"} {
			expectFieldError(t, h, put(ft, map[string]any{"enabled": true, "methods": []string{"email_code"}, "schema_id": id}),
				"/schema_id", "not_permitted")
		}
		// An optional object, an integer and a boolean are correct.
		r := put(ft, map[string]any{"enabled": true, "methods": []string{"email_code"}, "schema_id": "sch_optional"})
		h.expect(r, 200, "")
		if r.m(t)["schema_id"] != "sch_optional" {
			t.Fatalf("%s: %s", ft, r.body)
		}
	}
	// The verification flow has no profile step: the schema is correct there.
	h.expect(put("verification", map[string]any{"enabled": true, "methods": []string{"email_code"}, "schema_id": "sch_object"}), 200, "")
}
