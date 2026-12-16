package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// An assertion ID works one time at a connection, until the cleanup after its
// expiry (issue #37, migration 0014).
func TestUseSAMLAssertion(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	q := s.Q()
	ten := &store.Tenant{ID: "ten_saml", Slug: "saml", Name: "SAML", Issuer: "https://saml.example.com", UIURL: "https://saml.example.com/ui"}
	if err := q.CreateTenant(ctx, ten); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"con_a", "con_b"} {
		if err := q.CreateConnection(ctx, &store.Connection{TenantID: ten.ID, ID: id, Type: "saml", Name: "IdP", Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	use := func(conn, assertionID string, expires time.Time) bool {
		t.Helper()
		ok, err := q.UseSAMLAssertion(ctx, ten.ID, conn, assertionID, expires)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !use("con_a", "id-1", now.Add(time.Minute)) {
		t.Fatal("the first use was refused")
	}
	if use("con_a", "id-1", now.Add(time.Minute)) {
		t.Fatal("the second use was accepted: a replay")
	}
	// The ID of an assertion is unique at its identity provider only.
	if !use("con_b", "id-1", now.Add(time.Minute)) {
		t.Fatal("the same ID at a different connection was refused")
	}
	if !use("con_a", "id-old", now.Add(-time.Minute)) {
		t.Fatal("the first use of id-old was refused")
	}
	// The cleanup removes the expired record only.
	if err := q.DeleteExpired(ctx, ten.ID, now); err != nil {
		t.Fatal(err)
	}
	if use("con_a", "id-1", now.Add(time.Minute)) {
		t.Fatal("the cleanup removed a record that did not expire")
	}
	if !use("con_a", "id-old", now.Add(time.Minute)) {
		t.Fatal("the cleanup did not remove the expired record")
	}
	// The deletion of a connection removes its records.
	if _, err := q.DeleteConnection(ctx, ten.ID, "con_a"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM saml_assertions WHERE connection_id = 'con_a'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("records of the deleted connection: %d %v", n, err)
	}
}
