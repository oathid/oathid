package store_test

import (
	"context"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/migrations"
)

// pkeyCond returns the index condition of the scan of schema_migrations_pkey in the
// plan, or "".
func pkeyCond(plan map[string]any) string {
	if plan == nil {
		return ""
	}
	if plan["Index Name"] == "schema_migrations_pkey" {
		cond, _ := plan["Index Cond"].(string)
		return cond
	}
	children, _ := plan["Plans"].([]any)
	for _, c := range children {
		if child, ok := c.(map[string]any); ok {
			if cond := pkeyCond(child); cond != "" {
				return cond
			}
		}
	}
	return ""
}

// TestLatestMigration makes sure that LatestMigration is the version of the newest
// migration file.
func TestLatestMigration(t *testing.T) {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil || len(names) == 0 {
		t.Fatalf("migration files: %v %v", names, err)
	}
	slices.Sort(names)
	if got, want := store.LatestMigration(), strings.TrimSuffix(names[len(names)-1], ".sql"); got != want {
		t.Fatalf("LatestMigration() = %q, want %q", got, want)
	}
}

// TestMigrationAppliedPlan makes sure that the query of the readiness check reads one
// row of the primary key index of schema_migrations, also in its generic plan. Thus
// its cost does not depend on the data. The test sets enable_seqscan to off: then the
// planner uses an index if an index can give the row. Without the primary key, the
// plan has a sequential scan: thus the check can find a fault.
func TestMigrationAppliedPlan(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	plans := func(before string) []explained {
		t.Helper()
		tx, err := s.Pool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx) //nolint:errcheck
		if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off; `+before); err != nil {
			t.Fatal(err)
		}
		rec := &planRecorder{t: t, tx: tx, op: "ready"}
		applied, err := store.NewQ(rec).MigrationApplied(ctx, store.LatestMigration())
		if err != nil || !applied {
			t.Fatalf("MigrationApplied: %v %v", applied, err)
		}
		return rec.plans
	}
	indexRead := func(scans []planScan) bool {
		return len(scans) > 0 && !slices.ContainsFunc(scans, func(sc planScan) bool {
			return sc.node == "Seq Scan" || sc.index != "schema_migrations_pkey"
		})
	}
	got := plans("")
	if len(got) != 1 {
		t.Fatalf("%d queries, want 1", len(got))
	}
	if !indexRead(got[0].scans) || !indexRead(got[0].genericScans) {
		t.Fatalf("the plans do not read the primary key: %v %v", got[0].scans, got[0].genericScans)
	}
	// The index finds the row by its version: a scan of the whole index is not
	// sufficient.
	for name, plan := range map[string]map[string]any{"plan": got[0].plan, "generic plan": got[0].generic} {
		if cond := pkeyCond(plan); !strings.Contains(cond, "version") {
			t.Errorf("%s: the index condition is %q, want a condition on version", name, cond)
		}
	}
	if got := plans(`ALTER TABLE schema_migrations DROP CONSTRAINT schema_migrations_pkey`); indexRead(got[0].scans) {
		t.Fatalf("without the primary key: %v, want a sequential scan", got[0].scans)
	}
}
