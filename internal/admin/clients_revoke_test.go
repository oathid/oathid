package admin_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// TestClientUpdateRevokesTokens: some changes revoke the refresh tokens of the
// client. A client can send its tokens with less client authentication after the
// change, or loses its right to the tokens. The audit event client.updated records
// the causes and the count of the revoked tokens. Other changes keep the tokens.
func TestClientUpdateRevokesTokens(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tid := h.tenant("revoke")
	ident := &store.Identity{TenantID: tid, ID: id.New(id.Identity), SchemaID: store.DefaultSchemaID, State: "active",
		Traits: json.RawMessage(`{}`)}
	if err := h.s.Q().CreateIdentity(ctx, ident); err != nil {
		t.Fatal(err)
	}
	newClient := func(method string, extra map[string]any) string {
		t.Helper()
		body := map[string]any{"name": "Client", "token_endpoint_auth_method": method, "first_party": true,
			"redirect_uris": []string{"https://app.example.com/cb"}, "allowed_origins": []string{"https://app.example.com"},
			"scopes": []string{"openid", "offline_access", "orders:read"}}
		if method == "private_key_jwt" {
			body["jwks"] = testJWKS
		}
		for k, v := range extra {
			body[k] = v
		}
		r := h.do("POST", "/tenants/"+tid+"/clients", h.owner, body)
		h.expect(r, 201, "")
		return r.m(t)["id"].(string)
	}
	token := func(cid string) string {
		t.Helper()
		rt := &store.RefreshToken{TenantID: tid, ID: id.New(id.Refresh), TokenHash: id.Hash(id.Secret(16)), IdentityID: ident.ID,
			ClientID: cid, Scopes: []string{"openid", "offline_access"}, AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
		if err := h.s.Q().CreateRefreshToken(ctx, rt); err != nil {
			t.Fatal(err)
		}
		return rt.ID
	}
	// code stores a code of the client, pending or used.
	code := func(cid string, used bool) string {
		t.Helper()
		a := &store.AuthRequest{TenantID: tid, ID: id.New(id.AuthRequest), ClientID: cid, RedirectURI: "https://app.example.com/cb",
			Scopes: []string{"openid"}, Done: !used, CodeHash: id.Hash(id.Secret(16)), ExpiresAt: time.Now().Add(time.Minute)}
		if err := h.s.Q().CreateAuthRequest(ctx, a); err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	exists := func(arID string) bool {
		t.Helper()
		_, err := h.s.Q().GetAuthRequest(ctx, tid, arID)
		return err == nil
	}
	revoked := func(rtID string) bool {
		t.Helper()
		rt, err := h.s.Q().GetRefreshToken(ctx, tid, rtID)
		if err != nil {
			t.Fatal(err)
		}
		return rt.RevokedAt != nil
	}
	otherJWKS := map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256",
		"x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4", "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}}}

	tests := []struct {
		name   string
		method string
		extra  map[string]any // Members of the create request.
		patch  map[string]any
		causes []string // The revoke causes, or nil for no revoke.
	}{
		// Revoke.
		{"client_secret_basic to none", "client_secret_basic", nil,
			map[string]any{"token_endpoint_auth_method": "none"}, []string{"public_client"}},
		{"client_secret_post to none", "client_secret_post", nil,
			map[string]any{"token_endpoint_auth_method": "none"}, []string{"public_client"}},
		{"private_key_jwt to none", "private_key_jwt", nil,
			map[string]any{"token_endpoint_auth_method": "none", "jwks": nil}, []string{"public_client"}},
		{"first-party flag removed", "client_secret_basic", nil,
			map[string]any{"first_party": false}, []string{"first_party_removed"}},
		{"refresh_token grant removed", "client_secret_basic", nil,
			map[string]any{"grant_types": []string{"authorization_code"}}, []string{"refresh_token_grant_removed"}},
		{"to none and first-party flag removed", "client_secret_post", nil,
			map[string]any{"token_endpoint_auth_method": "none", "first_party": false}, []string{"public_client", "first_party_removed"}},
		// No revoke: the client authentication stays, and the right to the tokens stays.
		{"client_secret_basic to client_secret_post", "client_secret_basic", nil,
			map[string]any{"token_endpoint_auth_method": "client_secret_post"}, nil},
		{"client_secret_post to private_key_jwt", "client_secret_post", nil,
			map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks": testJWKS}, nil},
		{"private_key_jwt to client_secret_basic", "private_key_jwt", nil,
			map[string]any{"token_endpoint_auth_method": "client_secret_basic"}, nil},
		{"none to client_secret_basic", "none", nil,
			map[string]any{"token_endpoint_auth_method": "client_secret_basic"}, nil},
		{"jwks changed", "private_key_jwt", nil, map[string]any{"jwks": otherJWKS}, nil},
		{"redirect URI changed", "client_secret_basic", nil,
			map[string]any{"redirect_uris": []string{"https://app.example.com/other"}}, nil},
		{"redirect URIs removed", "client_secret_basic", nil, map[string]any{"redirect_uris": []string{}}, nil},
		{"scopes decreased", "client_secret_basic", nil, map[string]any{"scopes": []string{"openid", "offline_access"}}, nil},
		{"allowed origins removed", "none", nil, map[string]any{"allowed_origins": []string{}}, nil},
		{"first-party flag added", "client_secret_basic", map[string]any{"first_party": false},
			map[string]any{"first_party": true}, nil},
		{"name of a client without the refresh_token grant", "client_secret_basic",
			map[string]any{"grant_types": []string{"authorization_code"}}, map[string]any{"name": "Renamed"}, nil},
	}
	for _, tt := range tests {
		cid := newClient(tt.method, tt.extra)
		rt := token(cid)
		pending, used := code(cid, false), code(cid, true)
		r := h.do("PATCH", "/tenants/"+tid+"/clients/"+cid, h.owner, tt.patch, "If-Match", `"v1"`)
		h.expect(r, 200, "")
		ev, _ := h.lastClientUpdate(tid, cid)
		// A revoke removes the pending and the used codes. Without a revoke, the used
		// code stays. A removed redirect URI also removes the pending code.
		pendingGone := tt.causes != nil || strings.HasPrefix(tt.name, "redirect URI")
		if exists(pending) == pendingGone || exists(used) == (tt.causes != nil) {
			t.Errorf("%s: pending code exists %t, used code exists %t", tt.name, exists(pending), exists(used))
		}
		if tt.causes == nil {
			if revoked(rt) {
				t.Errorf("%s: the refresh token is revoked", tt.name)
			}
			if ev.Details["tokens_revoked"] != nil || ev.Details["revoke_causes"] != nil {
				t.Errorf("%s: audit details %v", tt.name, ev.Details)
			}
			continue
		}
		if !revoked(rt) {
			t.Errorf("%s: the refresh token is not revoked", tt.name)
		}
		var causes []string
		if list, ok := ev.Details["revoke_causes"].([]any); ok {
			for _, c := range list {
				s, _ := c.(string)
				causes = append(causes, s)
			}
		}
		if ev.Details["tokens_revoked"] != float64(1) || !slices.Equal(causes, tt.causes) {
			t.Errorf("%s: audit details %v, want the causes %v and 1 token", tt.name, ev.Details, tt.causes)
		}
	}
}
