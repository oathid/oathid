package admin_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// TestClientConsentPolicyVersion makes sure that the client resource has the field
// consent_policy_version with the default "1". The Admin API refuses a value that is
// too long or has control characters.
func TestClientConsentPolicyVersion(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("policy")
	base := "/tenants/" + tid + "/clients"
	third := func(extra map[string]any) map[string]any {
		b := map[string]any{"name": "Third", "token_endpoint_auth_method": "none", "redirect_uris": []string{"https://third.example.com/cb"}}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	r := h.do("POST", base, h.owner, third(map[string]any{"id": "cli_third", "consent_policy_version": "2026-12"}))
	h.expect(r, 201, "")
	if v := r.m(t)["consent_policy_version"]; v != "2026-12" {
		t.Fatalf("consent_policy_version = %v", v)
	}
	r = h.do("GET", base+"/cli_third", h.owner, nil)
	h.expect(r, 200, "")
	if v := r.m(t)["consent_policy_version"]; v != "2026-12" {
		t.Fatalf("read: consent_policy_version = %v", v)
	}
	// The limit counts characters, not bytes. The API removes the spaces at the two ends.
	for in, want := range map[string]string{strings.Repeat("ü", 64): strings.Repeat("ü", 64), "  v2  ": "v2", " ": "1"} {
		r = h.do("POST", base, h.owner, third(map[string]any{"consent_policy_version": in}))
		h.expect(r, 201, "")
		if v := r.m(t)["consent_policy_version"]; v != want {
			t.Fatalf("consent_policy_version %q: got %v, want %q", in, v, want)
		}
	}
	for _, bad := range []string{strings.Repeat("v", 65), strings.Repeat("ü", 65), "v1\n2"} {
		r = h.do("POST", base, h.owner, third(map[string]any{"consent_policy_version": bad}))
		h.expect(r, 400, "validation_failed")
		if !strings.Contains(string(r.body), `"pointer":"/consent_policy_version"`) {
			t.Fatalf("errors %s", r.body)
		}
	}
	// A merge patch with null sets the default.
	r = h.do("PATCH", base+"/cli_third", h.owner, map[string]any{"consent_policy_version": nil}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if v := r.m(t)["consent_policy_version"]; v != "1" {
		t.Fatalf("patch with null: consent_policy_version = %v", v)
	}
}

// TestClientUpdateKeepsConsentTokens makes sure that a change of a client without the
// first-party flag keeps its refresh tokens: the tokens have the consent of the
// person. A client that loses the first-party flag loses its refresh tokens, because
// it got them without a consent.
func TestClientUpdateKeepsConsentTokens(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tid := h.tenant("keep")
	base := "/tenants/" + tid + "/clients"
	h.expect(h.do("POST", base, h.owner, map[string]any{"id": "cli_third", "name": "Third", "token_endpoint_auth_method": "none",
		"redirect_uris": []string{"https://third.example.com/cb"}}), 201, "")
	h.expect(h.do("POST", base, h.owner, map[string]any{"id": "cli_first", "name": "First", "token_endpoint_auth_method": "none",
		"first_party": true, "redirect_uris": []string{"https://first.example.com/cb"}}), 201, "")
	ident := &store.Identity{TenantID: tid, ID: id.New(id.Identity), SchemaID: store.DefaultSchemaID, State: "active",
		Traits: json.RawMessage(`{}`)}
	if err := h.s.Q().CreateIdentity(ctx, ident); err != nil {
		t.Fatal(err)
	}
	token := func(client string) string {
		t.Helper()
		rt := &store.RefreshToken{TenantID: tid, ID: id.New(id.Refresh), TokenHash: id.Hash(id.Secret(16)), IdentityID: ident.ID,
			ClientID: client, Scopes: []string{"openid"}, AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
		if err := h.s.Q().CreateRefreshToken(ctx, rt); err != nil {
			t.Fatal(err)
		}
		return rt.ID
	}
	revoked := func(rtID string) bool {
		t.Helper()
		rt, err := h.s.Q().GetRefreshToken(ctx, tid, rtID)
		if err != nil {
			t.Fatal(err)
		}
		return rt.RevokedAt != nil
	}
	thirdToken, firstToken := token("cli_third"), token("cli_first")
	h.expect(h.do("PATCH", base+"/cli_third", h.owner, map[string]any{"name": "Third app"}, "If-Match", `"v1"`), 200, "")
	if revoked(thirdToken) {
		t.Fatal("a change of the name revoked the refresh token of a client without the first-party flag")
	}
	h.expect(h.do("PATCH", base+"/cli_first", h.owner, map[string]any{"first_party": false}, "If-Match", `"v1"`), 200, "")
	if !revoked(firstToken) {
		t.Fatal("the client lost the first-party flag, but its refresh token is not revoked")
	}
}
