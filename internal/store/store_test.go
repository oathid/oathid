package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

func TestMigrateAndSeed(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	km := keys.NewManager(s, storetest.MasterKey(t))
	if err := tenant.SeedDev(ctx, s, km, "oak_devkey"); err != nil {
		t.Fatal(err)
	}
	// The seed is idempotent.
	if err := tenant.SeedDev(ctx, s, km, "oak_devkey"); err != nil {
		t.Fatal(err)
	}
	tn, err := s.Q().GetTenantBySlug(ctx, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if tn.Issuer != "http://localhost:8000" || tn.Settings.WebAuthn.RPID != "localhost" {
		t.Fatalf("unexpected tenant %+v", tn)
	}
	c, err := s.Q().GetClient(ctx, tn.ID, "cli_sample")
	if err != nil || !c.FirstParty || !c.Public() {
		t.Fatalf("client %+v err %v", c, err)
	}
	if _, err := s.Q().GetAPIKeyByHash(ctx, id.Hash("oak_devkey")); err != nil {
		t.Fatal(err)
	}
	k, err := km.Current(ctx, tn.ID, keys.DefaultAlg)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := km.Sign(ctx, tn.ID, keys.DefaultAlg, "at+jwt", map[string]any{"sub": "x"})
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := km.Verify(ctx, tn.ID, tok, "at+jwt", &claims); err != nil || claims["sub"] != "x" {
		t.Fatalf("verify: %v %v", err, claims)
	}
	if err := km.Verify(ctx, tn.ID, tok, "JWT", &claims); err == nil {
		t.Fatal("the typ check must fail")
	}
	err = s.Tx(ctx, func(q *store.Q) error { return km.Rotate(ctx, q, tn.ID) })
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := km.Current(ctx, tn.ID, keys.DefaultAlg)
	if k2.KID == k.KID {
		t.Fatal("rotation did not change the current key")
	}
	// The token signed with the previous key is still valid.
	if err := km.Verify(ctx, tn.ID, tok, "at+jwt", &claims); err != nil {
		t.Fatal(err)
	}
	// The next, the current and the previous key of each algorithm.
	set, _ := km.JWKS(ctx, tn.ID)
	if len(set.Keys) != 6 {
		t.Fatalf("JWKS has %d keys, want 6", len(set.Keys))
	}
}

// TestPreviousSessionInsert makes sure that the session INSERT of the previous
// release, without the column methods, works on the schema of all migrations. The
// column gets its default, an empty list.
func TestPreviousSessionInsert(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	ten := &store.Tenant{ID: "ten_prev", Slug: "prev", Name: "Prev", Issuer: "https://prev.example.com", UIURL: "https://prev.example.com/ui"}
	if err := s.Q().CreateTenant(ctx, ten); err != nil {
		t.Fatal(err)
	}
	if err := s.Q().CreateIdentity(ctx, &store.Identity{TenantID: ten.ID, ID: "idn_prev", SchemaID: store.DefaultSchemaID,
		State: "active", Traits: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := s.Pool().Exec(ctx, `INSERT INTO sessions (tenant_id, id, identity_id, token_hash, amr, acr,
		authenticated_at, expires_at, ip_address, user_agent) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		ten.ID, "ses_prev", "idn_prev", []byte("hash"), []string{"otp"}, "urn:oathid:aal1", now, now.Add(time.Hour), nil, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.Q().GetSession(ctx, ten.ID, "ses_prev")
	if err != nil {
		t.Fatal(err)
	}
	if got.Methods == nil || len(got.Methods) != 0 {
		t.Fatalf("methods = %#v, want an empty list", got.Methods)
	}
}
