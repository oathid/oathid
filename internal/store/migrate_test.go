package store_test

import (
	"context"
	"io/fs"
	"slices"
	"testing"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/migrations"
)

// migrationApplied tells if schema_migrations has the version.
func migrationApplied(t *testing.T, ctx context.Context, s *store.Store, version string) bool {
	t.Helper()
	var ok bool
	if err := s.Pool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

// TestConcurrentMigrators makes sure that the advisory lock lets one migrator at a
// time apply the migrations. Two migrators start at the same time on an empty
// database. The two pass, and each migration is applied one time.
func TestConcurrentMigrators(t *testing.T) {
	ctx := context.Background()
	s := storetest.NewWith(t, storetest.Options{NoMigrations: true})
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil || len(names) == 0 {
		t.Fatalf("migration files: %v %v", names, err)
	}
	type run struct {
		applied []string
		err     error
	}
	runs := make(chan run, 2)
	for range 2 {
		go func() {
			applied, err := s.Migrate(ctx)
			runs <- run{applied, err}
		}()
	}
	var all []string
	for range 2 {
		r := <-runs
		if r.err != nil {
			t.Fatalf("a migrator: %v", r.err)
		}
		all = append(all, r.applied...)
	}
	slices.Sort(all)
	if len(all) != len(names) || len(slices.Compact(all)) != len(names) {
		t.Fatalf("the migrators applied %v, want each of the %d files one time", all, len(names))
	}
	if n := migrationCount(t, ctx, s); n != len(names) {
		t.Fatalf("schema_migrations has %d rows, want %d", n, len(names))
	}
}
