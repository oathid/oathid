package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// importsList is the list of the identity import jobs. Its table comes with
// migration 0010, thus it is not in lists(): seedMixed runs on the previous schema.
func importsList() list {
	return list{name: "ListIdentityImports", index: "identity_imports_pkey", newestFirst: true,
		want: byteOrder("imp_", mixedIDs, true),
		page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
			l, next, err := q.ListIdentityImports(ctx, mixedTenant, store.Page{Limit: 1, Cursor: c})
			return idsOf(l, func(v *store.IdentityImport) string { return v.ID }), next, err
		}}
}

// TestIdentityImportListOrder reads the pages of the job list on a database with a
// linguistic default collation. The pages give each ID one time, in descending byte
// order, from a backward scan of the primary key.
func TestIdentityImportListOrder(t *testing.T) {
	for _, collation := range linguistic {
		t.Run(collation, func(t *testing.T) {
			ctx := context.Background()
			s := storetest.NewWith(t, storetest.Options{Collation: collation})
			q := s.Q()
			if err := q.CreateTenant(ctx, &store.Tenant{ID: mixedTenant, Slug: "alpha", Name: "alpha",
				Issuer: "https://alpha.example.com", UIURL: "https://alpha.example.com/ui"}); err != nil {
				t.Fatal(err)
			}
			for _, m := range mixedIDs {
				if err := q.CreateIdentityImport(ctx, &store.IdentityImport{TenantID: mixedTenant, ID: "imp_" + m}); err != nil {
					t.Fatal(err)
				}
			}
			if !idOrderIsByteOrder(t, s, "identity_imports", "") || idOrderIsByteOrder(t, s, "identity_imports", `COLLATE "default"`) {
				t.Fatal("the test data cannot find a fault, or the column does not have the collation C")
			}
			l := importsList()
			if got := readPages(t, ctx, q, l); !slices.Equal(got, l.want) {
				t.Fatalf("pages give %v, want %v", got, l.want)
			}
			for _, cursor := range []string{"", l.want[0]} {
				plan := explainList(t, ctx, s, l, cursor)
				if ok, why := indexOrder(plan, l.index, true); !ok {
					t.Errorf("cursor %q: no index order: %s\nplan: %s", cursor, why, planText(plan))
				}
			}
		})
	}
}

// TestIdentityImportRecords writes a job and its lines, and processes them as the
// worker does.
func TestIdentityImportRecords(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	q := s.Q()
	tid := id.New(id.Tenant)
	if err := q.CreateTenant(ctx, &store.Tenant{ID: tid, Slug: "imports", Name: "Imports",
		Issuer: "https://imports.example.com", UIURL: "https://imports.example.com/ui"}); err != nil {
		t.Fatal(err)
	}
	key := "key_a"
	j := &store.IdentityImport{TenantID: tid, ID: id.New(id.IdentityImport), APIKeyID: &key}
	if err := q.CreateIdentityImport(ctx, j); err != nil {
		t.Fatal(err)
	}
	if j.State != store.ImportQueued || j.Errors == nil || len(j.Errors) != 0 || j.CompletedAt != nil {
		t.Fatalf("new job %+v", j)
	}
	lines := []store.ImportLine{{Number: 7, Data: []byte(`{"c":3}`)}, {Number: 2, Data: []byte(`{"a":1}`)}, {Number: 5}}
	if err := q.AddIdentityImportLines(ctx, tid, j.ID, lines); err != nil {
		t.Fatal(err)
	}
	if err := q.SetIdentityImportTotal(ctx, tid, j.ID, 3); err != nil {
		t.Fatal(err)
	}
	got, err := q.NextIdentityImportLines(ctx, tid, j.ID, 2)
	if err != nil || len(got) != 2 || got[0].Number != 2 || string(got[0].Data) != `{"a":1}` || got[1].Number != 5 || got[1].Data != nil {
		t.Fatalf("lines %+v %v", got, err)
	}

	// The row lock of a job stops a second worker.
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	held, err := store.NewQ(tx).ClaimIdentityImport(ctx, tid, j.ID)
	if err != nil || held.Total != 3 {
		t.Fatalf("claim %+v %v", held, err)
	}
	if _, err := q.ClaimIdentityImport(ctx, tid, j.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second claim: %v, want ErrNotFound", err)
	}
	for i := 0; i < store.MaxImportErrors+2; i++ {
		held.AddError(store.ImportError{Line: i + 1, Code: "required", Field: "/traits"})
	}
	held.Passed, held.Skipped, held.State = 4, 5, store.ImportRunning
	if err := store.NewQ(tx).UpdateIdentityImport(ctx, held); err != nil {
		t.Fatal(err)
	}
	if err := store.NewQ(tx).DeleteIdentityImportLines(ctx, tid, j.ID, 5); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	j, err = q.GetIdentityImport(ctx, tid, j.ID)
	if err != nil || j.State != store.ImportRunning || j.Failed != store.MaxImportErrors+2 || len(j.Errors) != store.MaxImportErrors ||
		!j.ErrorsTruncated || j.Passed != 4 || j.Skipped != 5 || j.CompletedAt != nil || *j.APIKeyID != key {
		t.Fatalf("job %+v %v", j, err)
	}
	if got, err := q.NextIdentityImportLines(ctx, tid, j.ID, 10); err != nil || len(got) != 1 || got[0].Number != 7 {
		t.Fatalf("lines after the delete %+v %v", got, err)
	}
	pending, err := q.PendingIdentityImports(ctx, 10)
	if err != nil || len(pending) != 1 || pending[0].ID != j.ID {
		t.Fatalf("pending %+v %v", pending, err)
	}
	j.State = store.ImportCompleted
	if err := q.UpdateIdentityImport(ctx, j); err != nil || j.CompletedAt == nil {
		t.Fatalf("complete %+v %v", j, err)
	}
	if _, err := q.ClaimIdentityImport(ctx, tid, j.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("claim of a complete job: %v", err)
	}
	if pending, err := q.PendingIdentityImports(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending %+v %v", pending, err)
	}

	// The deletion of the tenant removes the jobs and the lines.
	if err := q.DeleteTenant(ctx, tid); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_imports) + (SELECT count(*) FROM identity_import_lines)`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d rows stay, error %v", n, err)
	}
}

// TestSavepoint makes sure that an error in a savepoint rolls back only the changes of
// the savepoint.
func TestSavepoint(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	if err := s.Q().Savepoint(ctx, func(*store.Q) error { return nil }); !errors.Is(err, store.ErrNoTransaction) {
		t.Fatalf("savepoint without a transaction: %v", err)
	}
	stop := errors.New("stop")
	err := s.Tx(ctx, func(q *store.Q) error {
		if err := q.CreateTenant(ctx, &store.Tenant{ID: "ten_kept", Slug: "kept", Name: "kept", Issuer: "https://k.example.com", UIURL: "https://k.example.com"}); err != nil {
			return err
		}
		err := q.Savepoint(ctx, func(q *store.Q) error {
			if err := q.CreateTenant(ctx, &store.Tenant{ID: "ten_gone", Slug: "gone", Name: "gone", Issuer: "https://g.example.com", UIURL: "https://g.example.com"}); err != nil {
				return err
			}
			return stop
		})
		if !errors.Is(err, stop) {
			return err
		}
		// A unique violation in a savepoint does not stop the transaction.
		err = q.Savepoint(ctx, func(q *store.Q) error {
			return q.CreateTenant(ctx, &store.Tenant{ID: "ten_kept", Slug: "kept2", Name: "kept", Issuer: "https://k.example.com", UIURL: "https://k.example.com"})
		})
		if !errors.Is(err, store.ErrDuplicate) {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Q().GetTenant(ctx, "ten_kept"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Q().GetTenant(ctx, "ten_gone"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the tenant of the rolled back savepoint: %v", err)
	}
}
