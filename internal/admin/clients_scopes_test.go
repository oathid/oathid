package admin_test

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// TestClientScopeRemovalLimitsGrants: a PATCH removes scopes from a client. In the
// same transaction, the active refresh tokens and the pending codes of the client
// lose these scopes. The used, revoked and expired refresh tokens, the
// used codes and the grants of other clients do not change. A PATCH without a
// removal changes no grant, and a new grant of the scope does not add it again. The
// removal of offline_access revokes the refresh tokens with the cause
// refresh_token_grant_removed. The active consents for the client lose the removed
// scopes, and a consent without scopes is revoked. The audit event client.updated
// records tokens_scope_reduced, codes_scope_reduced and consents_reduced only if
// the count is more than 0.
func TestClientScopeRemovalLimitsGrants(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tid := h.tenant("scopes")
	newIdentity := func() *store.Identity {
		t.Helper()
		ident := &store.Identity{TenantID: tid, ID: id.New(id.Identity), SchemaID: store.DefaultSchemaID, State: "active",
			Traits: json.RawMessage(`{}`)}
		if err := h.s.Q().CreateIdentity(ctx, ident); err != nil {
			t.Fatal(err)
		}
		return ident
	}
	ident, ident2, ident3, ident4 := newIdentity(), newIdentity(), newIdentity(), newIdentity()
	all := []string{"openid", "email", "offline_access"}
	newClient := func(grants []string) string {
		t.Helper()
		r := h.do("POST", "/tenants/"+tid+"/clients", h.owner, map[string]any{"name": "App", "token_endpoint_auth_method": "none",
			"first_party": true, "redirect_uris": []string{"https://app.example.com/cb"}, "grant_types": grants, "scopes": all})
		h.expect(r, 201, "")
		return r.m(t)["id"].(string)
	}
	cid, other := newClient([]string{"authorization_code", "refresh_token"}), newClient([]string{"authorization_code", "refresh_token"})
	// token stores a refresh token. state is "active", "used", "revoked" or "expired".
	token := func(client, state string, scopes ...string) string {
		t.Helper()
		expires := time.Now().Add(time.Hour)
		if state == "expired" {
			expires = time.Now().Add(-time.Minute)
		}
		rt := &store.RefreshToken{TenantID: tid, ID: id.New(id.Refresh), TokenHash: id.Hash(id.Secret(16)), IdentityID: ident.ID,
			ClientID: client, Scopes: scopes, AuthTime: time.Now(), ExpiresAt: expires}
		if err := h.s.Q().CreateRefreshToken(ctx, rt); err != nil {
			t.Fatal(err)
		}
		var err error
		switch state {
		case "used":
			_, err = h.s.Q().MarkRefreshTokenUsed(ctx, tid, rt.ID, time.Now())
		case "revoked":
			err = h.s.Q().RevokeRefreshToken(ctx, tid, rt.ID, time.Now())
		}
		if err != nil {
			t.Fatal(err)
		}
		return rt.ID
	}
	tokenScopes := func(rtID string) []string {
		t.Helper()
		rt, err := h.s.Q().GetRefreshToken(ctx, tid, rtID)
		if err != nil {
			t.Fatal(err)
		}
		return rt.Scopes
	}
	revoked := func(rtID string) bool {
		t.Helper()
		rt, err := h.s.Q().GetRefreshToken(ctx, tid, rtID)
		if err != nil {
			t.Fatal(err)
		}
		return rt.RevokedAt != nil
	}
	// code stores a code. state is "pending" (not exchanged), "used" or "expired".
	code := func(client, state string, scopes ...string) string {
		t.Helper()
		expires := time.Now().Add(time.Minute)
		if state == "expired" {
			expires = time.Now().Add(-time.Minute)
		}
		a := &store.AuthRequest{TenantID: tid, ID: id.New(id.AuthRequest), ClientID: client, RedirectURI: "https://app.example.com/cb",
			Scopes: scopes, Done: state != "used", CodeHash: id.Hash(id.Secret(16)), ExpiresAt: expires}
		if err := h.s.Q().CreateAuthRequest(ctx, a); err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	codeScopes := func(arID string) []string {
		t.Helper()
		a, err := h.s.Q().GetAuthRequest(ctx, tid, arID)
		if err != nil {
			t.Fatal(err)
		}
		return a.Scopes
	}
	// patch sends a PATCH of the client and returns the details of its audit event.
	updates := map[string]int{}
	patch := func(client string, body map[string]any) map[string]any {
		t.Helper()
		updates[client]++
		h.expect(h.do("PATCH", "/tenants/"+tid+"/clients/"+client, h.owner, body, "If-Match", `"v`+strconv.Itoa(updates[client])+`"`), 200, "")
		ev, _ := h.lastClientUpdate(tid, client)
		return ev.Details
	}
	want := func(name string, got []string, scopes ...string) {
		t.Helper()
		if !slices.Equal(got, scopes) {
			t.Fatalf("%s: scopes %v, want %v", name, got, scopes)
		}
	}

	// consent stores a consent of the identity for the client.
	consent := func(identityID, client string, scopes ...string) {
		t.Helper()
		if err := h.s.Q().GrantConsent(ctx, &store.Consent{TenantID: tid, IdentityID: identityID, ClientID: client,
			Purpose: store.ConsentPurposeClientAccess, PolicyVersion: "1", Scopes: scopes}); err != nil {
			t.Fatal(err)
		}
	}
	consentOf := func(identityID, client string) *store.Consent {
		t.Helper()
		cs, err := h.s.Q().GetConsent(ctx, tid, identityID, client)
		if err != nil {
			t.Fatal(err)
		}
		return cs
	}

	active, subset := token(cid, "active", all...), token(cid, "active", "openid", "offline_access")
	// A token from before this rule: it has a scope that the client does not have.
	legacy := token(cid, "active", "openid", "address", "offline_access")
	used, gone, expired := token(cid, "used", all...), token(cid, "revoked", all...), token(cid, "expired", all...)
	otherToken := token(other, "active", all...)
	pending, usedCode, expiredCode := code(cid, "pending", "openid", "email"), code(cid, "used", "openid", "email"), code(cid, "expired", "openid", "email")
	otherCode := code(other, "pending", "openid", "email")
	consent(ident.ID, cid, all...)
	consent(ident2.ID, cid, "email")
	consent(ident3.ID, cid, "openid", "email")
	revokedConsent, err := h.s.Q().RevokeConsent(ctx, tid, ident3.ID, cid, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	consent(ident4.ID, cid, "openid")
	untouched := consentOf(ident4.ID, cid)
	consent(ident.ID, other, all...)

	// A PATCH without a removal: a new name and a new scope.
	details := patch(cid, map[string]any{"name": "Renamed", "scopes": append(slices.Clone(all), "profile")})
	if details["tokens_scope_reduced"] != nil || details["codes_scope_reduced"] != nil || details["consents_reduced"] != nil {
		t.Fatalf("PATCH without a removal: audit details %v", details)
	}
	want("token from before the rule after a PATCH without a removal", tokenScopes(legacy), "openid", "address", "offline_access")
	want("consent after a PATCH without a removal", consentOf(ident.ID, cid).Scopes, all...)
	want("active token after a PATCH without a removal", tokenScopes(active), all...)
	want("pending code after a PATCH without a removal", codeScopes(pending), "openid", "email")

	// The removal of email and profile.
	details = patch(cid, map[string]any{"scopes": []string{"openid", "offline_access"}})
	if details["tokens_scope_reduced"] != float64(2) || details["codes_scope_reduced"] != float64(1) ||
		details["consents_reduced"] != float64(2) ||
		details["tokens_revoked"] != nil || details["revoke_causes"] != nil {
		t.Fatalf("removal of email: audit details %v", details)
	}
	want("active token", tokenScopes(active), "openid", "offline_access")
	want("token with the remaining scopes", tokenScopes(subset), "openid", "offline_access")
	want("used token", tokenScopes(used), all...)
	want("revoked token", tokenScopes(gone), all...)
	want("expired token", tokenScopes(expired), all...)
	want("token of the other client", tokenScopes(otherToken), all...)
	want("pending code", codeScopes(pending), "openid")
	want("used code", codeScopes(usedCode), "openid", "email")
	want("expired code", codeScopes(expiredCode), "openid", "email")
	want("code of the other client", codeScopes(otherCode), "openid", "email")
	want("token from before the rule", tokenScopes(legacy), "openid", "offline_access")
	if cs := consentOf(ident.ID, cid); cs.RevokedAt != nil || !slices.Equal(cs.Scopes, []string{"openid", "offline_access"}) {
		t.Fatalf("consent after the removal: %+v", cs)
	}
	if cs := consentOf(ident2.ID, cid); cs.RevokedAt == nil || len(cs.Scopes) != 0 {
		t.Fatalf("consent without remaining scopes: %+v", cs)
	}
	if cs := consentOf(ident3.ID, cid); !slices.Equal(cs.Scopes, []string{"openid", "email"}) || cs.RevokedAt == nil ||
		!cs.RevokedAt.Equal(*revokedConsent.RevokedAt) || !cs.UpdatedAt.Equal(revokedConsent.UpdatedAt) {
		t.Fatalf("revoked consent after the removal: %+v, before %+v", cs, revokedConsent)
	}
	want("consent for the other client", consentOf(ident.ID, other).Scopes, all...)
	if cs := consentOf(ident4.ID, cid); !cs.UpdatedAt.Equal(untouched.UpdatedAt) || cs.RevokedAt != nil {
		t.Fatalf("consent without a removed scope after the removal: %+v, before %+v", cs, untouched)
	}
	if revoked(active) {
		t.Fatal("the removal of email revoked the active token")
	}

	// A new grant of email to the client does not add it to the stored grants.
	if details := patch(cid, map[string]any{"scopes": all}); details["tokens_scope_reduced"] != nil {
		t.Fatalf("new grant of email: audit details %v", details)
	}
	want("active token after a new grant of email", tokenScopes(active), "openid", "offline_access")
	want("pending code after a new grant of email", codeScopes(pending), "openid")
	want("consent after a new grant of email", consentOf(ident.ID, cid).Scopes, "openid", "offline_access")

	// The removal of offline_access revokes the refresh tokens of the client. The
	// count has all tokens that were not revoked: also the used and expired tokens.
	details = patch(cid, map[string]any{"scopes": []string{"openid", "email"}})
	causes, _ := details["revoke_causes"].([]any)
	if details["tokens_revoked"] != float64(5) || details["consents_reduced"] != float64(1) || len(causes) != 1 || causes[0] != "refresh_token_grant_removed" ||
		details["tokens_scope_reduced"] != nil || details["codes_scope_reduced"] != nil {
		t.Fatalf("removal of offline_access: audit details %v", details)
	}
	want("consent after the removal of offline_access", consentOf(ident.ID, cid).Scopes, "openid")
	for _, rt := range []string{active, subset, used, expired, legacy} {
		if !revoked(rt) {
			t.Fatalf("the removal of offline_access did not revoke the token %s", rt)
		}
	}
	if revoked(otherToken) {
		t.Fatal("the removal of offline_access revoked the token of the other client")
	}

	// A client without the grant refresh_token cannot get offline_access. Thus a
	// removal of a scope also removes offline_access from its codes, as the token
	// endpoint does. The removal of offline_access does not revoke, and the codes
	// stay. The code with offline_access is not possible through the authorization
	// endpoint: this test stores it.
	noRefresh := newClient([]string{"authorization_code"})
	noRefreshCode := code(noRefresh, "pending", all...)
	if details := patch(noRefresh, map[string]any{"scopes": []string{"openid", "offline_access"}}); details["codes_scope_reduced"] != float64(1) ||
		details["consents_reduced"] != nil {
		t.Fatalf("removal of email without the grant refresh_token: audit details %v", details)
	}
	want("code of the client without the grant refresh_token", codeScopes(noRefreshCode), "openid")
	details = patch(noRefresh, map[string]any{"scopes": []string{"openid"}})
	if details["revoke_causes"] != nil || details["tokens_revoked"] != nil || details["codes_scope_reduced"] != nil {
		t.Fatalf("removal of offline_access without the grant refresh_token: audit details %v", details)
	}
	want("code after the removal of offline_access", codeScopes(noRefreshCode), "openid")
}
