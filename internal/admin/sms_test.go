package admin_test

import (
	"net/url"
	"slices"
	"testing"
)

// phoneSchemaDoc is an identity schema with a phone trait.
var phoneSchemaDoc = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"email":  map[string]any{"type": "string", "x-oathid": map[string]any{"identifier": "email"}},
		"mobile": map[string]any{"type": "string", "x-oathid": map[string]any{"identifier": "phone"}},
	},
}

// TestSMSCountriesSetting makes sure that the tenant setting sms_countries has the
// default empty list and accepts the ISO 3166-1 alpha-2 codes of the phone metadata
// (record 0032, item 7a).
func TestSMSCountriesSetting(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("smsregions")
	r := h.do("GET", "/tenants/"+tid, h.owner, nil)
	h.expect(r, 200, "")
	if got, ok := r.m(t)["settings"].(map[string]any)["sms_countries"].([]any); !ok || len(got) != 0 {
		t.Fatalf("default: %s", r.body)
	}
	for _, c := range []struct {
		value   any
		pointer string
	}{
		{[]string{"gb"}, "/settings/sms_countries/0"},
		{[]string{"GB", "GBR"}, "/settings/sms_countries/1"},
		{[]string{"XX"}, "/settings/sms_countries/0"},
		{[]string{"+44"}, "/settings/sms_countries/0"},
	} {
		expectFieldError(t, h, patchSettings(h, tid, map[string]any{"sms_countries": c.value}), c.pointer, "invalid")
	}
	r = patchSettings(h, tid, map[string]any{"sms_countries": []string{"GB", "FR", "GB", "CA"}})
	h.expect(r, 200, "")
	got := r.m(t)["settings"].(map[string]any)["sms_countries"].([]any)
	if len(got) != 3 || got[0] != "GB" || got[1] != "FR" || got[2] != "CA" {
		t.Fatalf("sms_countries: %s", r.body)
	}
	// A new tenant can have the setting.
	r = createTenant(h, "smsnew", map[string]any{"sms_countries": []string{"DE"}})
	h.expect(r, 201, "")
	if got := r.m(t)["settings"].(map[string]any)["sms_countries"].([]any); len(got) != 1 || got[0] != "DE" {
		t.Fatalf("create: %s", r.body)
	}
}

// TestSMSCodeMethod makes sure that the flow definitions of sign_in, registration and
// verification accept the method sms_code with two conditions: the tenant has at
// least one SMS region, and the identity schema of the flow has a phone trait. While
// a flow definition has sms_code, the tenant cannot remove all regions (record 0032,
// items 7a and 44).
func TestSMSCodeMethod(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("smsmethod")
	base := "/tenants/" + tid + "/flow-definitions/"
	put := func(ft string, body map[string]any) resp {
		t.Helper()
		r := h.do("GET", base+ft, h.owner, nil)
		return h.do("PUT", base+ft, h.owner, body, "If-Match", r.header.Get("ETag"))
	}
	sms := map[string]any{"enabled": true, "methods": []string{"email_code", "sms_code"}}

	// No region.
	expectFieldError(t, h, put("sign_in", sms), "/methods", "not_permitted")
	h.expect(patchSettings(h, tid, map[string]any{"sms_countries": []string{"GB"}}), 200, "")
	// The default schema has no phone trait.
	expectFieldError(t, h, put("sign_in", sms), "/methods", "not_permitted")
	r := h.do("POST", "/tenants/"+tid+"/schemas", h.owner, map[string]any{"id": "sch_phone", "name": "Phone", "schema": phoneSchemaDoc})
	h.expect(r, 201, "")
	withSchema := map[string]any{"enabled": true, "methods": []string{"email_code", "sms_code"}, "schema_id": "sch_phone"}
	for _, ft := range []string{"sign_in", "registration", "verification"} {
		r := put(ft, withSchema)
		h.expect(r, 200, "")
		if got := r.m(t)["methods"].([]any); !slices.Contains(got, any("sms_code")) {
			t.Fatalf("%s: %s", ft, r.body)
		}
	}
	for _, ft := range []string{"recovery", "settings"} {
		h.expect(put(ft, map[string]any{"enabled": true, "methods": []string{"sms_code"}}), 400, "validation_failed")
	}

	// While a flow definition has sms_code, the tenant keeps at least one region.
	expectFieldError(t, h, patchSettings(h, tid, map[string]any{"sms_countries": []string{}}), "/settings/sms_countries", "required")
	expectFieldError(t, h, patchSettings(h, tid, map[string]any{"sms_countries": nil}), "/settings/sms_countries", "required")
	h.expect(patchSettings(h, tid, map[string]any{"sms_countries": []string{"FR"}}), 200, "")
	for _, ft := range []string{"sign_in", "registration", "verification"} {
		h.expect(put(ft, map[string]any{"enabled": true, "methods": []string{"email_code"}}), 200, "")
	}
	r = patchSettings(h, tid, map[string]any{"sms_countries": []string{}})
	h.expect(r, 200, "")
	if got := r.m(t)["settings"].(map[string]any)["sms_countries"].([]any); len(got) != 0 {
		t.Fatalf("after the removal: %s", r.body)
	}
}

// TestIdentityFilterPhone makes sure that the filter identifier of the identity list
// finds an identity by its phone number, in each form that the normalization
// accepts.
func TestIdentityFilterPhone(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("smsfilter")
	r := h.do("POST", "/tenants/"+tid+"/schemas", h.owner, map[string]any{"id": "sch_phone", "name": "Phone", "schema": phoneSchemaDoc})
	h.expect(r, 201, "")
	r = h.do("POST", "/tenants/"+tid+"/identities", h.owner, map[string]any{"schema_id": "sch_phone", "traits": map[string]any{"mobile": "+44 20 7946 0000"}})
	h.expect(r, 201, "")
	iid := r.m(t)["id"].(string)
	idfs := r.m(t)["identifiers"].([]any)
	if len(idfs) != 1 || idfs[0].(map[string]any)["type"] != "phone" || idfs[0].(map[string]any)["value"] != "+442079460000" {
		t.Fatalf("identifiers: %s", r.body)
	}
	for v, want := range map[string]int{"+442079460000": 1, "+44 20 7946 0000": 1, "+442079460001": 0, "020 7946 0000": 0} {
		r := h.do("GET", "/tenants/"+tid+"/identities?identifier="+url.QueryEscape(v), h.owner, nil)
		h.expect(r, 200, "")
		var list struct {
			Data []map[string]any `json:"data"`
		}
		r.decode(t, &list)
		if len(list.Data) != want || (want == 1 && list.Data[0]["id"] != iid) {
			t.Fatalf("%q: %s", v, r.body)
		}
	}
	// An unencoded "+" in the query is a space after the decode: the filter reads it
	// as the "+" of the number.
	r = h.do("GET", "/tenants/"+tid+"/identities?identifier=+442079460000", h.owner, nil)
	h.expect(r, 200, "")
	var list struct {
		Data []map[string]any `json:"data"`
	}
	r.decode(t, &list)
	if len(list.Data) != 1 || list.Data[0]["id"] != iid {
		t.Fatalf("unencoded +: %s", r.body)
	}
	// A phone trait that is not a valid number gets a validation error.
	r = h.do("POST", "/tenants/"+tid+"/identities", h.owner, map[string]any{"schema_id": "sch_phone", "traits": map[string]any{"mobile": "020 7946 0000"}})
	expectFieldError(t, h, r, "/traits/mobile", "invalid_phone")
}
