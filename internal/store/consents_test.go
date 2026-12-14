package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// consentFixture makes a tenant, two identities and the clients cli_b and cli_A. The
// ID cli_A sorts before cli_b in byte order only.
func consentFixture(t *testing.T) (*store.Store, *store.Tenant) {
	t.Helper()
	ctx := context.Background()
	s := storetest.New(t)
	q := s.Q()
	ten := &store.Tenant{ID: "ten_cons", Slug: "cons", Name: "Cons", Issuer: "https://cons.example.com", UIURL: "https://cons.example.com/ui"}
	if err := q.CreateTenant(ctx, ten); err != nil {
		t.Fatal(err)
	}
	for _, idn := range []string{"idn_one", "idn_two"} {
		if err := q.CreateIdentity(ctx, &store.Identity{TenantID: ten.ID, ID: idn, SchemaID: store.DefaultSchemaID,
			State: "active", Traits: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []*store.Client{
		{TenantID: ten.ID, ID: "cli_b", Name: "B app", TokenEndpointAuthMethod: "none"},
		{TenantID: ten.ID, ID: "cli_A", Name: "A app", TokenEndpointAuthMethod: "none", ConsentPolicyVersion: "2026-12"},
	} {
		if err := q.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	return s, ten
}

// TestConsentRecords makes sure of these rules:
//   - A grant adds the new scopes to an active consent of the same policy version.
//   - A new policy version and a revocation start a new set of scopes.
//   - ListConsents gives each consent with the client name, also a revoked consent.
//
// The data export of an identity uses ListConsents.
func TestConsentRecords(t *testing.T) {
	ctx := context.Background()
	s, ten := consentFixture(t)
	q := s.Q()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	// grant stores a consent of idn_one. Each grant is a transaction of its own, thus
	// the database clock gives each one a later time.
	grant := func(client, version string, scopes ...string) *store.Consent {
		t.Helper()
		c := &store.Consent{TenantID: ten.ID, IdentityID: "idn_one", ClientID: client, Purpose: store.ConsentPurposeClientAccess,
			PolicyVersion: version, Scopes: scopes}
		if err := q.GrantConsent(ctx, c); err != nil {
			t.Fatal(err)
		}
		return c
	}

	first := grant("cli_b", "1", "openid", "email")
	if first.GrantedAt.IsZero() || !first.UpdatedAt.Equal(first.GrantedAt) || !first.Active() ||
		!slices.Equal(first.Scopes, []string{"openid", "email"}) {
		t.Fatalf("first grant: %+v", first)
	}
	// The same version: the union of the scopes, in the sequence of the grants. The
	// grant time stays.
	c := grant("cli_b", "1", "email", "offline_access", "openid")
	if !c.GrantedAt.Equal(first.GrantedAt) || !c.UpdatedAt.After(first.UpdatedAt) ||
		!slices.Equal(c.Scopes, []string{"openid", "email", "offline_access"}) {
		t.Fatalf("second grant: %+v", c)
	}
	client, err := q.GetClient(ctx, ten.ID, "cli_b")
	if err != nil {
		t.Fatal(err)
	}
	if client.ConsentPolicyVersion != store.DefaultConsentPolicyVersion {
		t.Fatalf("policy version of a client without a value: %q", client.ConsentPolicyVersion)
	}
	for _, tc := range []struct {
		scopes []string
		want   bool
	}{
		{[]string{"openid"}, true},
		{[]string{"openid", "email", "offline_access"}, true},
		{[]string{"openid", "profile"}, false},
	} {
		got, err := q.ConsentCovers(ctx, ten.ID, "idn_one", client, tc.scopes)
		if err != nil || got != tc.want {
			t.Errorf("covers %v: %v %v, want %v", tc.scopes, got, err, tc.want)
		}
	}
	// A different identity has no consent.
	if got, err := q.ConsentCovers(ctx, ten.ID, "idn_two", client, []string{"openid"}); err != nil || got {
		t.Fatalf("covers for a different identity: %v %v", got, err)
	}
	// After a new policy version of the client, the consent does not cover the scopes.
	client.ConsentPolicyVersion = "2"
	if got, err := q.ConsentCovers(ctx, ten.ID, "idn_one", client, []string{"openid"}); err != nil || got {
		t.Fatalf("covers with a new policy version: %v %v", got, err)
	}
	// A consent for the new version keeps only the new scopes.
	c = grant("cli_b", "2", "openid")
	if !c.GrantedAt.Equal(first.GrantedAt) || c.PolicyVersion != "2" || !slices.Equal(c.Scopes, []string{"openid"}) {
		t.Fatalf("grant for a new version: %+v", c)
	}

	// A revocation keeps the row. A second revocation finds no active consent.
	rv, err := q.RevokeConsent(ctx, ten.ID, "idn_one", "cli_b", t0.Add(3*time.Hour))
	if err != nil || rv.Active() || rv.Allows([]string{"openid"}) {
		t.Fatalf("revoke: %+v %v", rv, err)
	}
	if _, err := q.RevokeConsent(ctx, ten.ID, "idn_one", "cli_b", t0.Add(4*time.Hour)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second revocation: %v", err)
	}
	if _, err := q.RevokeConsent(ctx, ten.ID, "idn_two", "cli_b", t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revocation without a consent: %v", err)
	}
	// A grant after the revocation is a new grant: new scopes and a new grant time.
	c = grant("cli_b", "2", "profile")
	if !c.GrantedAt.After(first.GrantedAt) || !c.Active() || !slices.Equal(c.Scopes, []string{"profile"}) {
		t.Fatalf("grant after the revocation: %+v", c)
	}
	if _, err := q.RevokeConsent(ctx, ten.ID, "idn_one", "cli_b", t0.Add(6*time.Hour)); err != nil {
		t.Fatal(err)
	}
	grant("cli_A", "2026-12", "openid")

	list, err := q.ListConsents(ctx, ten.ID, "idn_one")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].ClientID != "cli_A" || list[1].ClientID != "cli_b" {
		t.Fatalf("list: %+v", list)
	}
	if list[0].ClientName != "A app" || list[0].PolicyVersion != "2026-12" || !list[0].Active() ||
		list[0].Purpose != store.ConsentPurposeClientAccess {
		t.Fatalf("active consent: %+v", list[0])
	}
	if list[1].ClientName != "B app" || list[1].RevokedAt == nil || !list[1].RevokedAt.Equal(t0.Add(6*time.Hour)) ||
		!slices.Equal(list[1].Scopes, []string{"profile"}) {
		t.Fatalf("revoked consent: %+v", list[1])
	}
	if other, err := q.ListConsents(ctx, ten.ID, "idn_two"); err != nil || len(other) != 0 {
		t.Fatalf("list of a different identity: %v %v", other, err)
	}
}

// TestConsentCascade makes sure that the deletion of an identity or of a client
// removes its consents. Thus a new client with the ID of a deleted client does not
// get its consents.
func TestConsentCascade(t *testing.T) {
	ctx := context.Background()
	s, ten := consentFixture(t)
	q := s.Q()
	for _, k := range [][2]string{{"idn_one", "cli_b"}, {"idn_two", "cli_b"}, {"idn_two", "cli_A"}} {
		if err := q.GrantConsent(ctx, &store.Consent{TenantID: ten.ID, IdentityID: k[0], ClientID: k[1],
			Purpose: store.ConsentPurposeClientAccess, PolicyVersion: "1", Scopes: []string{"openid"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.DeleteClient(ctx, ten.ID, "cli_b"); err != nil {
		t.Fatal(err)
	}
	if err := q.CreateClient(ctx, &store.Client{TenantID: ten.ID, ID: "cli_b", Name: "New B", TokenEndpointAuthMethod: "none"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.GetConsent(ctx, ten.ID, "idn_one", "cli_b"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("consent of a deleted client: %v", err)
	}
	if err := q.DeleteIdentity(ctx, ten.ID, "idn_two"); err != nil {
		t.Fatal(err)
	}
	if list, err := q.ListConsents(ctx, ten.ID, "idn_two"); err != nil || len(list) != 0 {
		t.Fatalf("consents of a deleted identity: %v %v", list, err)
	}
}

// TestPreviousClientInsert makes sure that the client INSERT of release 0.1, without
// the columns consent_policy_version, ios_app_ids and android_apps, works on the
// schema of all migrations. The columns get their defaults (record 0025).
func TestPreviousClientInsert(t *testing.T) {
	ctx := context.Background()
	s, ten := consentFixture(t)
	if _, err := s.Pool().Exec(ctx, `INSERT INTO clients (tenant_id, id, name, first_party, redirect_uris,
		post_logout_redirect_uris, allowed_origins, grant_types, scopes, token_endpoint_auth_method, secret_hash, jwks,
		id_token_alg, theme_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		ten.ID, "cli_prev", "Prev", false, []string{"https://prev.example.com/cb"}, []string{}, []string{},
		[]string{"authorization_code"}, []string{"openid"}, "none", nil, nil, "RS256", nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.Q().GetClient(ctx, ten.ID, "cli_prev")
	if err != nil {
		t.Fatal(err)
	}
	if got.ConsentPolicyVersion != store.DefaultConsentPolicyVersion {
		t.Fatalf("consent policy version = %q, want the default", got.ConsentPolicyVersion)
	}
	if got.IOSAppIDs == nil || len(got.IOSAppIDs) != 0 || got.AndroidApps == nil || len(got.AndroidApps) != 0 {
		t.Fatalf("native apps = %v %v, want two empty lists", got.IOSAppIDs, got.AndroidApps)
	}
}
