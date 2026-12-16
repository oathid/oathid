package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// TestAPIKeyAllTenants makes sure that the store keeps the access to all tenants as
// the flag AllTenants, with an empty list of tenants (issue #237). A key with the
// flag and a list of tenants is not possible.
func TestAPIKeyAllTenants(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	for _, c := range []struct {
		name    string
		all     bool
		tenants []string
	}{
		{"all", true, nil},
		{"one", false, []string{"ten_a"}},
	} {
		raw := "oak_" + c.name
		k := &store.APIKey{ID: id.New(id.APIKey), Name: c.name, Role: "auditor", AllTenants: c.all, TenantIDs: c.tenants,
			KeyHash: id.Hash(raw)}
		if err := s.Q().CreateAPIKey(ctx, k); err != nil {
			t.Fatal(err)
		}
		got, err := s.Q().GetAPIKeyByHash(ctx, id.Hash(raw))
		if err != nil {
			t.Fatal(err)
		}
		if got.AllTenants != c.all || len(got.TenantIDs) != len(c.tenants) || k.AllTenants != c.all {
			t.Fatalf("%s: all_tenants %v, tenant_ids %v", c.name, got.AllTenants, got.TenantIDs)
		}
	}
	bad := &store.APIKey{ID: id.New(id.APIKey), Name: "bad", Role: "auditor", AllTenants: true, TenantIDs: []string{"ten_a"},
		KeyHash: id.Hash("oak_bad")}
	if err := s.Q().CreateAPIKey(ctx, bad); err == nil {
		t.Fatal("the store accepts a key with all tenants and a list of tenants")
	}
}

// TestAPIKeyTenantScopeConstraint makes sure that the database refuses a key of a
// role other than owner with all_tenants = false and an empty tenant_ids. This
// release gives such a key no tenant, but the previous release gives it all
// tenants. Thus a rollback must not find such a row (record 0025).
func TestAPIKeyTenantScopeConstraint(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	insert := `INSERT INTO api_keys (id, name, role, tenant_ids, all_tenants, key_hash) VALUES ($1, $2, $3, $4, $5, $6)`
	for _, c := range []struct {
		role    string
		tenants []string
		all     bool
		ok      bool
	}{
		{"owner", []string{}, false, true},
		{"tenant_admin", []string{}, true, true},
		{"support_agent", []string{"ten_a"}, false, true},
		{"tenant_admin", []string{}, false, false},
		{"support_agent", []string{}, false, false},
		{"auditor", []string{}, false, false},
	} {
		kid := id.New(id.APIKey)
		_, err := s.Pool().Exec(ctx, insert, kid, c.role, c.role, c.tenants, c.all, id.Hash(kid))
		var pgErr *pgconn.PgError
		switch {
		case c.ok && err != nil:
			t.Errorf("%s, tenants %v, all_tenants %v: %v", c.role, c.tenants, c.all, err)
		case !c.ok && (!errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "api_keys_tenant_scope"):
			t.Errorf("%s, tenants %v, all_tenants %v: %v, want the check violation of api_keys_tenant_scope",
				c.role, c.tenants, c.all, err)
		}
	}
	// The INSERT of the previous release does not name all_tenants: the default
	// false. The constraint refuses it without tenants.
	old := `INSERT INTO api_keys (id, name, role, tenant_ids, key_hash) VALUES ($1, 'old', 'auditor', $2, $3)`
	if _, err := s.Pool().Exec(ctx, old, id.New(id.APIKey), []string{"ten_a"}, id.Hash("oak_old_a")); err != nil {
		t.Fatalf("the INSERT of the previous release with a tenant: %v", err)
	}
	_, err := s.Pool().Exec(ctx, old, id.New(id.APIKey), []string{}, id.Hash("oak_old_none"))
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "api_keys_tenant_scope" {
		t.Fatalf("the INSERT of the previous release without tenants: %v", err)
	}
}
