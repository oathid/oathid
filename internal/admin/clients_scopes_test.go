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

// grantKit makes and reads the stored grants of the clients of a test.
type grantKit struct {
	t   *testing.T
	h   *harness
	ctx context.Context
	// updates counts the PATCH requests of each tenant and client, for If-Match.
	updates map[string]int
}

func newGrantKit(t *testing.T) *grantKit {
	return &grantKit{t: t, h: newHarness(t), ctx: context.Background(), updates: map[string]int{}}
}

func (k *grantKit) identity(tid string) string {
	k.t.Helper()
	ident := &store.Identity{TenantID: tid, ID: id.New(id.Identity), SchemaID: store.DefaultSchemaID, State: "active",
		Traits: json.RawMessage(`{}`)}
	if err := k.h.s.Q().CreateIdentity(k.ctx, ident); err != nil {
		k.t.Fatal(err)
	}
	return ident.ID
}

// client makes a first-party client with the ID cid through the Admin API.
func (k *grantKit) client(tid, cid string, grants, scopes []string) {
	k.t.Helper()
	k.h.expect(k.h.do("POST", "/tenants/"+tid+"/clients", k.h.owner, map[string]any{"id": cid, "name": "App",
		"token_endpoint_auth_method": "none", "first_party": true, "redirect_uris": []string{"https://app.example.com/cb"},
		"grant_types": grants, "scopes": scopes}), 201, "")
}

// patch sends a PATCH of the client and returns the details of its audit event.
func (k *grantKit) patch(tid, cid string, body map[string]any) map[string]any {
	k.t.Helper()
	k.updates[tid+"/"+cid]++
	k.h.expect(k.h.do("PATCH", "/tenants/"+tid+"/clients/"+cid, k.h.owner, body, "If-Match",
		`"v`+strconv.Itoa(k.updates[tid+"/"+cid])+`"`), 200, "")
	ev, _ := k.h.lastClientUpdate(tid, cid)
	return ev.Details
}

// token stores a refresh token. state is "active", "used", "revoked" or "expired".
func (k *grantKit) token(tid, identityID, cid, state string, scopes ...string) string {
	k.t.Helper()
	expires := time.Now().Add(time.Hour)
	if state == "expired" {
		expires = time.Now().Add(-time.Minute)
	}
	rt := &store.RefreshToken{TenantID: tid, ID: id.New(id.Refresh), TokenHash: id.Hash(id.Secret(16)), IdentityID: identityID,
		ClientID: cid, Scopes: scopes, AuthTime: time.Now(), ExpiresAt: expires}
	if err := k.h.s.Q().CreateRefreshToken(k.ctx, rt); err != nil {
		k.t.Fatal(err)
	}
	var err error
	switch state {
	case "used":
		_, err = k.h.s.Q().MarkRefreshTokenUsed(k.ctx, tid, rt.ID, time.Now())
	case "revoked":
		err = k.h.s.Q().RevokeRefreshToken(k.ctx, tid, rt.ID, time.Now())
	}
	if err != nil {
		k.t.Fatal(err)
	}
	return rt.ID
}

func (k *grantKit) tokenOf(tid, rtID string) *store.RefreshToken {
	k.t.Helper()
	rt, err := k.h.s.Q().GetRefreshToken(k.ctx, tid, rtID)
	if err != nil {
		k.t.Fatal(err)
	}
	return rt
}

// code stores a code. state is "pending" (not exchanged), "used" or "expired".
func (k *grantKit) code(tid, cid, state string, scopes ...string) string {
	k.t.Helper()
	expires := time.Now().Add(time.Minute)
	if state == "expired" {
		expires = time.Now().Add(-time.Minute)
	}
	a := &store.AuthRequest{TenantID: tid, ID: id.New(id.AuthRequest), ClientID: cid, RedirectURI: "https://app.example.com/cb",
		Scopes: scopes, Done: state != "used", CodeHash: id.Hash(id.Secret(16)), ExpiresAt: expires}
	if err := k.h.s.Q().CreateAuthRequest(k.ctx, a); err != nil {
		k.t.Fatal(err)
	}
	return a.ID
}

func (k *grantKit) codeScopes(tid, arID string) []string {
	k.t.Helper()
	a, err := k.h.s.Q().GetAuthRequest(k.ctx, tid, arID)
	if err != nil {
		k.t.Fatalf("code %s: %v", arID, err)
	}
	return a.Scopes
}

// consent stores a consent of the identity for the client.
func (k *grantKit) consent(tid, identityID, cid string, scopes ...string) *store.Consent {
	k.t.Helper()
	cs := &store.Consent{TenantID: tid, IdentityID: identityID, ClientID: cid, Purpose: store.ConsentPurposeClientAccess,
		PolicyVersion: "1", Scopes: scopes}
	if err := k.h.s.Q().GrantConsent(k.ctx, cs); err != nil {
		k.t.Fatal(err)
	}
	return cs
}

func (k *grantKit) consentOf(tid, identityID, cid string) *store.Consent {
	k.t.Helper()
	cs, err := k.h.s.Q().GetConsent(k.ctx, tid, identityID, cid)
	if err != nil {
		k.t.Fatal(err)
	}
	return cs
}

func (k *grantKit) want(name string, got []string, scopes ...string) {
	k.t.Helper()
	if !slices.Equal(got, scopes) {
		k.t.Fatalf("%s: scopes %v, want %v", name, got, scopes)
	}
}

// noCounts makes sure that the audit details have no count of changed grants.
func (k *grantKit) noCounts(name string, details map[string]any) {
	k.t.Helper()
	for _, key := range []string{"tokens_scope_reduced", "codes_scope_reduced", "consents_reduced", "consents_revoked"} {
		if details[key] != nil {
			k.t.Fatalf("%s: audit details %v", name, details)
		}
	}
}

// TestClientScopeChangeLimitsGrants: a PATCH changes the scopes that a client can get
// (Client.KeepScopes). In the same transaction, these changes occur:
//   - The active refresh tokens, the codes and the active consents of the client
//     lose each scope that the client lost or got. The used codes also lose them:
//     an exchange of a used code can be in progress, and it reads the scopes of the
//     code again before its issue.
//   - A consent without scopes is revoked.
//   - The removal of offline_access revokes the refresh tokens with the cause
//     refresh_token_grant_removed. The codes stay.
//
// These records do not change:
//   - The used and revoked refresh tokens and the revoked consents.
//   - The grants of a different client or tenant.
//
// An addition of a scope that no grant holds changes nothing. The audit event
// client.updated records each count only if it is more than 0.
func TestClientScopeChangeLimitsGrants(t *testing.T) {
	k := newGrantKit(t)
	tid, tid2 := k.h.tenant("scopes"), k.h.tenant("scopes-other")
	const cid, other = "cli_app", "cli_other"
	all := []string{"openid", "email", "offline_access"}
	refresh := []string{"authorization_code", "refresh_token"}
	k.client(tid, cid, refresh, all)
	k.client(tid, other, refresh, all)
	k.client(tid2, cid, refresh, all) // The same client ID in a different tenant.
	ident, ident2, ident3, ident4 := k.identity(tid), k.identity(tid), k.identity(tid), k.identity(tid)
	identB := k.identity(tid2)

	active, subset := k.token(tid, ident, cid, "active", all...), k.token(tid, ident, cid, "active", "openid", "offline_access")
	expired := k.token(tid, ident, cid, "expired", all...)
	// Duplicates, not in the sequence of the alphabet: the change keeps the sequence
	// and each scope one time.
	dup := k.token(tid, ident, cid, "active", "openid", "email", "offline_access", "openid")
	used, gone := k.token(tid, ident, cid, "used", all...), k.token(tid, ident, cid, "revoked", all...)
	pending, expiredCode := k.code(tid, cid, "pending", "openid", "email"), k.code(tid, cid, "expired", "openid", "email")
	usedCode, offlineCode := k.code(tid, cid, "used", "openid", "email"), k.code(tid, cid, "pending", "openid", "offline_access")
	k.consent(tid, ident, cid, all...)
	k.consent(tid, ident2, cid, "email")
	k.consent(tid, ident3, cid, "openid", "email")
	revokedConsent, err := k.h.s.Q().RevokeConsent(k.ctx, tid, ident3, cid, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	untouched := k.consent(tid, ident4, cid, "openid")
	otherToken, otherCode := k.token(tid, ident, other, "active", all...), k.code(tid, other, "pending", "openid", "email")
	k.consent(tid, ident, other, all...)
	tenantToken, tenantCode := k.token(tid2, identB, cid, "active", all...), k.code(tid2, cid, "pending", "openid", "email")
	k.consent(tid2, identB, cid, all...)

	// A new name and a new scope that no grant holds: no change, no count.
	details := k.patch(tid, cid, map[string]any{"name": "Renamed", "scopes": append(slices.Clone(all), "profile")})
	k.noCounts("addition of a scope that no grant holds", details)
	k.want("active token after the addition", k.tokenOf(tid, active).Scopes, all...)
	k.want("pending code after the addition", k.codeScopes(tid, pending), "openid", "email")
	if cs := k.consentOf(tid, ident4, cid); !cs.UpdatedAt.Equal(untouched.UpdatedAt) {
		t.Fatalf("consent after the addition: %+v, before %+v", cs, untouched)
	}

	// The removal of email and profile.
	details = k.patch(tid, cid, map[string]any{"scopes": []string{"openid", "offline_access"}})
	if details["tokens_scope_reduced"] != float64(3) || details["codes_scope_reduced"] != float64(3) ||
		details["consents_reduced"] != float64(1) || details["consents_revoked"] != float64(1) ||
		details["tokens_revoked"] != nil || details["revoke_causes"] != nil {
		t.Fatalf("removal of email: audit details %v", details)
	}
	k.want("active token", k.tokenOf(tid, active).Scopes, "openid", "offline_access")
	k.want("expired token", k.tokenOf(tid, expired).Scopes, "openid", "offline_access")
	k.want("token with duplicates", k.tokenOf(tid, dup).Scopes, "openid", "offline_access")
	k.want("token with the remaining scopes", k.tokenOf(tid, subset).Scopes, "openid", "offline_access")
	k.want("used token", k.tokenOf(tid, used).Scopes, all...)
	k.want("revoked token", k.tokenOf(tid, gone).Scopes, all...)
	k.want("pending code", k.codeScopes(tid, pending), "openid")
	k.want("expired code", k.codeScopes(tid, expiredCode), "openid")
	k.want("used code", k.codeScopes(tid, usedCode), "openid")
	k.want("code without a removed scope", k.codeScopes(tid, offlineCode), "openid", "offline_access")
	if cs := k.consentOf(tid, ident, cid); cs.RevokedAt != nil || !slices.Equal(cs.Scopes, []string{"openid", "offline_access"}) {
		t.Fatalf("consent after the removal: %+v", cs)
	}
	if cs := k.consentOf(tid, ident2, cid); cs.RevokedAt == nil || len(cs.Scopes) != 0 {
		t.Fatalf("consent without remaining scopes: %+v", cs)
	}
	if cs := k.consentOf(tid, ident3, cid); !slices.Equal(cs.Scopes, []string{"openid", "email"}) ||
		!cs.RevokedAt.Equal(*revokedConsent.RevokedAt) || !cs.UpdatedAt.Equal(revokedConsent.UpdatedAt) {
		t.Fatalf("revoked consent after the removal: %+v, before %+v", cs, revokedConsent)
	}
	if cs := k.consentOf(tid, ident4, cid); !cs.UpdatedAt.Equal(untouched.UpdatedAt) || cs.RevokedAt != nil {
		t.Fatalf("consent without a removed scope after the removal: %+v, before %+v", cs, untouched)
	}
	k.want("token of the other client", k.tokenOf(tid, otherToken).Scopes, all...)
	k.want("code of the other client", k.codeScopes(tid, otherCode), "openid", "email")
	k.want("consent for the other client", k.consentOf(tid, ident, other).Scopes, all...)
	k.want("token in the other tenant", k.tokenOf(tid2, tenantToken).Scopes, all...)
	k.want("code in the other tenant", k.codeScopes(tid2, tenantCode), "openid", "email")
	k.want("consent in the other tenant", k.consentOf(tid2, identB, cid).Scopes, all...)

	// These grants hold email while the client does not have it, for example from
	// before this rule. The new grant of email removes it from them.
	early := k.token(tid, ident, cid, "active", all...)
	earlyCode := k.code(tid, cid, "pending", "openid", "email")
	ident5 := k.identity(tid)
	k.consent(tid, ident5, cid, "openid", "email")
	details = k.patch(tid, cid, map[string]any{"scopes": all})
	if details["tokens_scope_reduced"] != float64(1) || details["codes_scope_reduced"] != float64(1) ||
		details["consents_reduced"] != float64(1) || details["consents_revoked"] != nil {
		t.Fatalf("new grant of email: audit details %v", details)
	}
	k.want("token from the removal time", k.tokenOf(tid, early).Scopes, "openid", "offline_access")
	k.want("code from the removal time", k.codeScopes(tid, earlyCode), "openid")
	k.want("consent from the removal time", k.consentOf(tid, ident5, cid).Scopes, "openid")
	k.want("active token after a new grant of email", k.tokenOf(tid, active).Scopes, "openid", "offline_access")
	k.want("token of the other client after the new grant", k.tokenOf(tid, otherToken).Scopes, all...)
	k.want("token in the other tenant after the new grant", k.tokenOf(tid2, tenantToken).Scopes, all...)

	// The removal of offline_access revokes the refresh tokens of the client. The
	// count has all tokens that were not revoked: also the used and expired tokens.
	// The codes stay, and the pending codes lose offline_access.
	details = k.patch(tid, cid, map[string]any{"scopes": []string{"openid", "email"}})
	causes, _ := details["revoke_causes"].([]any)
	if details["tokens_revoked"] != float64(6) || len(causes) != 1 || causes[0] != "refresh_token_grant_removed" ||
		details["tokens_scope_reduced"] != nil || details["codes_scope_reduced"] != float64(1) ||
		details["consents_reduced"] != float64(1) || details["consents_revoked"] != nil {
		t.Fatalf("removal of offline_access: audit details %v", details)
	}
	for _, rt := range []string{active, subset, expired, used, early, dup} {
		if k.tokenOf(tid, rt).RevokedAt == nil {
			t.Fatalf("the removal of offline_access did not revoke the token %s", rt)
		}
	}
	k.want("code with offline_access", k.codeScopes(tid, offlineCode), "openid")
	k.want("used code after the removal of offline_access", k.codeScopes(tid, usedCode), "openid")
	k.want("consent after the removal of offline_access", k.consentOf(tid, ident, cid).Scopes, "openid")
	if k.tokenOf(tid, otherToken).RevokedAt != nil || k.tokenOf(tid2, tenantToken).RevokedAt != nil {
		t.Fatal("the removal of offline_access revoked a token of a different client")
	}
}

// TestClientRefreshGrantChangeLimitsGrants: the scope offline_access is permitted only
// with the grant refresh_token (Client.KeepScopes). Thus a change of the grant
// changes the scopes that the client can get. A change of offline_access without the
// grant changes nothing. The test stores the codes and the consents with
// offline_access directly. The authorization endpoint does not give them to a client
// without the grant.
func TestClientRefreshGrantChangeLimitsGrants(t *testing.T) {
	k := newGrantKit(t)
	tid := k.h.tenant("grants")
	all := []string{"openid", "email", "offline_access"}
	k.client(tid, "cli_code", []string{"authorization_code"}, all)
	ident := k.identity(tid)
	pending := k.code(tid, "cli_code", "pending", "openid", "offline_access")
	k.consent(tid, ident, "cli_code", "openid", "offline_access")

	// Without the grant, a removal of offline_access does not change the scopes that
	// the client can get. Thus there is no revoke and no change.
	details := k.patch(tid, "cli_code", map[string]any{"scopes": []string{"openid", "email"}})
	if details["revoke_causes"] != nil || details["tokens_revoked"] != nil {
		t.Fatalf("removal of offline_access without the grant: audit details %v", details)
	}
	k.noCounts("removal of offline_access without the grant", details)
	k.want("code after the removal of offline_access without the grant", k.codeScopes(tid, pending), "openid", "offline_access")

	// The scope comes again, and then the grant: the client then can get
	// offline_access, thus the grants lose it.
	k.noCounts("new grant of offline_access without the grant", k.patch(tid, "cli_code", map[string]any{"scopes": all}))
	details = k.patch(tid, "cli_code", map[string]any{"grant_types": []string{"authorization_code", "refresh_token"}})
	if details["codes_scope_reduced"] != float64(1) || details["consents_reduced"] != float64(1) {
		t.Fatalf("new grant refresh_token: audit details %v", details)
	}
	k.want("code after the new grant refresh_token", k.codeScopes(tid, pending), "openid")
	k.want("consent after the new grant refresh_token", k.consentOf(tid, ident, "cli_code").Scopes, "openid")
}
