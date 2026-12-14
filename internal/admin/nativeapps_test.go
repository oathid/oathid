package admin_test

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/httpx"
)

const testFingerprint = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"

// fieldCodes returns the field errors of a validation problem as "pointer code".
func fieldCodes(t *testing.T, r resp) []string {
	t.Helper()
	var p httpx.Problem
	r.decode(t, &p)
	var out []string
	for _, f := range p.Errors {
		out = append(out, f.Pointer+" "+f.Code)
	}
	return out
}

// TestClientNativeApps makes sure that the Admin API keeps the native apps of a
// first-party client, and refuses apps that are not valid.
func TestClientNativeApps(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("native")
	base := "/tenants/" + tid + "/clients"

	r := h.do("POST", base, h.owner, map[string]any{
		"id": "cli_mobile", "name": "Mobile", "token_endpoint_auth_method": "none", "first_party": true,
		"redirect_uris": []string{"com.example.app:/callback"},
		"ios_app_ids":   []string{"ABCDE12345.com.example.app"},
		"android_apps": []map[string]any{{"package_name": "com.example.app",
			"sha256_cert_fingerprints": []string{strings.ToLower(testFingerprint)}}},
	})
	h.expect(r, 201, "")
	c := r.m(t)
	if !reflect.DeepEqual(c["ios_app_ids"], []any{"ABCDE12345.com.example.app"}) {
		t.Fatalf("ios_app_ids: %v", c["ios_app_ids"])
	}
	// The fingerprint is in uppercase.
	want := []any{map[string]any{"package_name": "com.example.app", "sha256_cert_fingerprints": []any{testFingerprint}}}
	if !reflect.DeepEqual(c["android_apps"], want) {
		t.Fatalf("android_apps: %v", c["android_apps"])
	}
	stored, err := h.s.Q().GetClient(context.Background(), tid, "cli_mobile")
	if err != nil || stored.AndroidApps[0].SHA256CertFingerprints[0] != testFingerprint {
		t.Fatalf("stored: %+v %v", stored, err)
	}

	// A client without native apps has two empty lists.
	r = h.do("POST", base, h.owner, map[string]any{"name": "Web", "token_endpoint_auth_method": "none", "first_party": true})
	h.expect(r, 201, "")
	if c := r.m(t); !reflect.DeepEqual(c["ios_app_ids"], []any{}) || !reflect.DeepEqual(c["android_apps"], []any{}) {
		t.Fatalf("empty lists: %s", r.body)
	}

	// A merge patch replaces the lists.
	r = h.do("PATCH", base+"/cli_mobile", h.owner, map[string]any{"ios_app_ids": []string{}}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if c := r.m(t); !reflect.DeepEqual(c["ios_app_ids"], []any{}) || len(c["android_apps"].([]any)) != 1 {
		t.Fatalf("patch: %s", r.body)
	}

	// A client without the first-party flag cannot have native apps: an app uses
	// the passkeys of the tenant without the consent step.
	r = h.do("POST", base, h.owner, map[string]any{"name": "Partner", "token_endpoint_auth_method": "none",
		"redirect_uris": []string{"https://partner.example.com/cb"}, "ios_app_ids": []string{"ZZZZZ99999.com.partner.app"},
		"android_apps": []map[string]any{{"package_name": "com.partner.app", "sha256_cert_fingerprints": []string{testFingerprint}}}})
	h.expect(r, 400, "validation_failed")
	if got := fieldCodes(t, r); !reflect.DeepEqual(got, []string{"/ios_app_ids first_party_required", "/android_apps first_party_required"}) {
		t.Fatalf("third party: %v", got)
	}
	// A client that loses the first-party flag must lose its apps in the same
	// request.
	r = h.do("PATCH", base+"/cli_mobile", h.owner, map[string]any{"first_party": false}, "If-Match", `"v2"`)
	h.expect(r, 400, "validation_failed")
	r = h.do("PATCH", base+"/cli_mobile", h.owner, map[string]any{"first_party": false, "android_apps": []any{}}, "If-Match", `"v2"`)
	h.expect(r, 200, "")

	// Values that are not valid.
	// The limit is 20 apps of each kind.
	many := make([]string, 21)
	for i := range many {
		many[i] = "ABCDE12345.com.example.a" + strconv.Itoa(i)
	}
	for name, tc := range map[string]struct {
		body map[string]any
		want []string
	}{
		"ios formats": {map[string]any{"ios_app_ids": []string{"com.example.app", "abcde12345.com.example.app", "ABCDE1234.com.x",
			"ABCDE12345.", "ABCDE12345.com.example.app", "ABCDE12345.com.example.app"}},
			[]string{"/ios_app_ids/0 invalid", "/ios_app_ids/1 invalid", "/ios_app_ids/2 invalid", "/ios_app_ids/3 invalid", "/ios_app_ids/5 duplicate"}},
		"ios too many": {map[string]any{"ios_app_ids": many}, []string{"/ios_app_ids too_many"}},
		"android package": {map[string]any{"android_apps": []map[string]any{
			{"sha256_cert_fingerprints": []string{testFingerprint}},
			{"package_name": "app", "sha256_cert_fingerprints": []string{testFingerprint}},
			{"package_name": "com.example.app", "sha256_cert_fingerprints": []string{testFingerprint}},
			{"package_name": "com.example.app", "sha256_cert_fingerprints": []string{testFingerprint}},
		}}, []string{"/android_apps/0/package_name required", "/android_apps/1/package_name invalid", "/android_apps/3/package_name duplicate"}},
		"android fingerprints": {map[string]any{"android_apps": []map[string]any{
			{"package_name": "com.example.a"},
			{"package_name": "com.example.b", "sha256_cert_fingerprints": []string{
				"14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42", "146DE983C5730650D8EEB9952F34FC6416A08342E61DBEA88A0496B23FCF44E5",
				testFingerprint, strings.ToLower(testFingerprint)}},
		}}, []string{"/android_apps/0/sha256_cert_fingerprints required", "/android_apps/1/sha256_cert_fingerprints/0 invalid",
			"/android_apps/1/sha256_cert_fingerprints/1 invalid", "/android_apps/1/sha256_cert_fingerprints/3 duplicate"}},
	} {
		body := map[string]any{"name": name, "token_endpoint_auth_method": "none", "first_party": true}
		for k, v := range tc.body {
			body[k] = v
		}
		r := h.do("POST", base, h.owner, body)
		h.expect(r, 400, "validation_failed")
		if got := fieldCodes(t, r); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
