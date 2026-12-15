package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// TestTenantSecretRecords examines the store of the tenant secrets: a put makes or
// replaces a secret, the list gives the names in byte order in a database with a
// linguistic collation, and the deletion of a tenant removes its secrets.
func TestTenantSecretRecords(t *testing.T) {
	for _, collation := range linguistic {
		t.Run(collation, func(t *testing.T) {
			ctx := context.Background()
			s := storetest.NewWithCollation(t, collation)
			q := s.Q()
			for _, tid := range []string{"ten_a", "ten_b"} {
				if err := q.CreateTenant(ctx, &store.Tenant{ID: tid, Slug: "s-" + tid[4:], Name: tid,
					Issuer: "https://" + tid[4:] + ".example.com", UIURL: "https://" + tid[4:] + ".example.com/ui"}); err != nil {
					t.Fatal(err)
				}
			}
			// In a linguistic collation, the order of these names is not their byte order.
			names := []string{"beta_2", "beta2", "beta.2", "beta-2", "alpha"}
			for _, n := range names {
				if _, created, err := q.PutTenantSecret(ctx, "ten_a", n, []byte("enc-"+n)); err != nil || !created {
					t.Fatalf("put %s: %v %v", n, created, err)
				}
			}
			if _, _, err := q.PutTenantSecret(ctx, "ten_b", "alpha", []byte("enc-b")); err != nil {
				t.Fatal(err)
			}
			first, err := q.GetTenantSecret(ctx, "ten_a", "alpha")
			if err != nil || string(first.ValueEnc) != "enc-alpha" {
				t.Fatalf("get: %+v %v", first, err)
			}
			s2, created, err := q.PutTenantSecret(ctx, "ten_a", "alpha", []byte("enc-new"))
			if err != nil || created || !s2.CreatedAt.Equal(first.CreatedAt) || !s2.UpdatedAt.After(first.UpdatedAt) {
				t.Fatalf("replace: %+v %v %v, first %+v", s2, created, err, first)
			}
			if got, _ := q.GetTenantSecret(ctx, "ten_a", "alpha"); string(got.ValueEnc) != "enc-new" {
				t.Fatalf("the value after the replace: %q", got.ValueEnc)
			}

			var all []string
			cursor := ""
			for range 10 {
				page, next, err := q.ListTenantSecrets(ctx, "ten_a", store.Page{Limit: 2, Cursor: cursor})
				if err != nil {
					t.Fatal(err)
				}
				for _, p := range page {
					if p.ValueEnc != nil || p.TenantID != "ten_a" {
						t.Fatalf("list item %+v", p)
					}
					all = append(all, p.Name)
				}
				if next == "" {
					break
				}
				cursor = next
			}
			want := slices.Clone(names)
			slices.Sort(want)
			if !slices.Equal(all, want) {
				t.Fatalf("names %v, want the byte order %v", all, want)
			}

			if err := q.DeleteTenantSecret(ctx, "ten_a", "beta2"); err != nil {
				t.Fatal(err)
			}
			if err := q.DeleteTenantSecret(ctx, "ten_a", "beta2"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("a second delete: %v", err)
			}
			if err := q.DeleteTenant(ctx, "ten_a"); err != nil {
				t.Fatal(err)
			}
			if page, _, err := q.ListTenantSecrets(ctx, "ten_a", store.Page{}); err != nil || len(page) != 0 {
				t.Fatalf("the secrets of the deleted tenant: %v %v", page, err)
			}
			if _, err := q.GetTenantSecret(ctx, "ten_b", "alpha"); err != nil {
				t.Fatalf("the secret of the other tenant: %v", err)
			}
		})
	}
}
