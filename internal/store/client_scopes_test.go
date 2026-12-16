package store_test

import (
	"slices"
	"testing"

	"github.com/oathid/oathid/internal/store"
)

// TestClientKeepScopes: KeepScopes keeps the scopes that the client has, in their
// sequence and one time each. The scope offline_access is permitted only with the
// grant refresh_token.
func TestClientKeepScopes(t *testing.T) {
	scopes := []string{"openid", "email", "offline_access"}
	withRefresh := &store.Client{Scopes: scopes, GrantTypes: []string{"authorization_code", "refresh_token"}}
	withoutRefresh := &store.Client{Scopes: scopes, GrantTypes: []string{"authorization_code"}}
	tests := []struct {
		name string
		c    *store.Client
		in   []string
		want []string
	}{
		{"duplicates", withRefresh, []string{"email", "openid", "email", "openid"}, []string{"email", "openid"}},
		{"scope of a different client", withRefresh, []string{"openid", "address"}, []string{"openid"}},
		{"offline_access with the grant", withRefresh, []string{"offline_access", "openid"}, []string{"offline_access", "openid"}},
		{"offline_access without the grant", withoutRefresh, []string{"openid", "offline_access"}, []string{"openid"}},
		{"no scope", withRefresh, nil, nil},
	}
	for _, tt := range tests {
		if got := tt.c.KeepScopes(tt.in); !slices.Equal(got, tt.want) {
			t.Errorf("%s: KeepScopes(%v) = %v, want %v", tt.name, tt.in, got, tt.want)
		}
	}
}
