package store_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// noTx is the first line of a migration that runs without a transaction.
const noTx = "-- oathid:no-transaction\n"

// TestNoTransactionMigration makes sure that the store runs a migration with the
// marker without a transaction, one statement at a time. PostgreSQL refuses CREATE
// INDEX CONCURRENTLY in a transaction. The store records the migration only after
// all statements pass. After a failure, the next run builds the indexes that do not
// exist, and skips the indexes that exist.
func TestNoTransactionMigration(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	fsys := fstest.MapFS{
		"9001_notx_table.sql": {Data: []byte(`CREATE TABLE notx_t (tenant_id text, a int);`)},
		"9002_notx_indexes.sql": {Data: []byte(noTx + `-- A comment; with a semicolon.
CREATE INDEX CONCURRENTLY IF NOT EXISTS notx_a_idx ON notx_t (tenant_id, a);
/* The column b does not exist at the first run; */
CREATE INDEX CONCURRENTLY IF NOT EXISTS notx_b_idx ON notx_t (tenant_id, b);
`)},
	}
	applied, err := s.MigrateFS(ctx, fsys)
	if err == nil || !strings.Contains(err.Error(), "9002_notx_indexes") || !strings.Contains(err.Error(), "notx_b_idx") {
		t.Fatalf("first run: error %v, want the error of the index notx_b_idx of 9002_notx_indexes", err)
	}
	if !slices.Equal(applied, []string{"9001_notx_table"}) {
		t.Fatalf("first run: applied %v, want [9001_notx_table]", applied)
	}
	if migrationApplied(t, ctx, s, "9002_notx_indexes") {
		t.Fatal("the store recorded a migration with a failed statement")
	}
	if valid, ok := indexValid(t, ctx, s, "notx_a_idx"); !ok || !valid {
		t.Fatalf("notx_a_idx after the first run: exists %v, valid %v, want a valid index", ok, valid)
	}

	if _, err := s.Pool().Exec(ctx, `ALTER TABLE notx_t ADD COLUMN b int`); err != nil {
		t.Fatal(err)
	}
	applied, err = s.MigrateFS(ctx, fsys)
	if err != nil || !slices.Equal(applied, []string{"9002_notx_indexes"}) {
		t.Fatalf("second run: applied %v, error %v, want [9002_notx_indexes]", applied, err)
	}
	for _, ix := range []string{"notx_a_idx", "notx_b_idx"} {
		if valid, ok := indexValid(t, ctx, s, ix); !ok || !valid {
			t.Errorf("%s after the second run: exists %v, valid %v, want a valid index", ix, ok, valid)
		}
	}
	if applied, err := s.MigrateFS(ctx, fsys); err != nil || len(applied) > 0 {
		t.Fatalf("third run: applied %v, error %v, want nothing", applied, err)
	}
}

// TestNoTransactionMigrationRebuildsInvalidIndex makes sure that the next run drops
// and builds again an index that stays invalid after a failed build. IF NOT EXISTS alone
// skips the invalid index, and PostgreSQL does not use it.
func TestNoTransactionMigrationRebuildsInvalidIndex(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	if _, err := s.Pool().Exec(ctx, `CREATE TABLE notx_u (a int); INSERT INTO notx_u VALUES (1), (1)`); err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{
		"9101_notx_unique.sql": {Data: []byte(noTx + `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS notx_u_idx ON notx_u (a);`)},
	}
	// The duplicate rows stop the build. The index stays, and it is invalid.
	if _, err := s.MigrateFS(ctx, fsys); err == nil {
		t.Fatal("the build of a unique index on duplicate rows gave no error")
	}
	if valid, ok := indexValid(t, ctx, s, "notx_u_idx"); !ok || valid {
		t.Fatalf("notx_u_idx after the failed build: exists %v, valid %v, want an invalid index", ok, valid)
	}
	if migrationApplied(t, ctx, s, "9101_notx_unique") {
		t.Fatal("the store recorded a migration with a failed statement")
	}

	if _, err := s.Pool().Exec(ctx, `DELETE FROM notx_u; INSERT INTO notx_u VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	applied, err := s.MigrateFS(ctx, fsys)
	if err != nil || !slices.Equal(applied, []string{"9101_notx_unique"}) {
		t.Fatalf("second run: applied %v, error %v, want [9101_notx_unique]", applied, err)
	}
	if valid, ok := indexValid(t, ctx, s, "notx_u_idx"); !ok || !valid {
		t.Fatalf("notx_u_idx after the second run: exists %v, valid %v, want a valid index", ok, valid)
	}
}

// TestNoTransactionMigrationNameOfOtherRelation makes sure that the store does not
// record the migration if a different relation has the name of an index. Then IF NOT
// EXISTS skips the build with a notice only.
func TestNoTransactionMigrationNameOfOtherRelation(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	if _, err := s.Pool().Exec(ctx, `CREATE TABLE notx_v (a int); CREATE VIEW notx_v_idx AS SELECT a FROM notx_v`); err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{
		"9401_notx_view.sql": {Data: []byte(noTx + `CREATE INDEX CONCURRENTLY IF NOT EXISTS notx_v_idx ON notx_v (a);`)},
	}
	if _, err := s.MigrateFS(ctx, fsys); err == nil || !strings.Contains(err.Error(), "not a valid index") {
		t.Fatalf("error %v, want an error that tells that notx_v_idx is not a valid index", err)
	}
	if migrationApplied(t, ctx, s, "9401_notx_view") {
		t.Fatal("the store recorded a migration without its index")
	}
}

// TestNoTransactionMigrationRefusesOtherStatements makes sure that a migration with
// the marker can contain only CREATE INDEX CONCURRENTLY IF NOT EXISTS statements.
// The store refuses the file before it runs a statement. Without the marker,
// PostgreSQL refuses CREATE INDEX CONCURRENTLY in the transaction of the migration.
func TestNoTransactionMigrationRefusesOtherStatements(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	if _, err := s.Pool().Exec(ctx, `CREATE TABLE notx_r (a int)`); err != nil {
		t.Fatal(err)
	}
	const build = "CREATE INDEX CONCURRENTLY IF NOT EXISTS notx_r_idx ON notx_r (a);\n"
	for _, c := range []struct {
		name, src, want string
	}{
		{"9201_table", noTx + build + "CREATE TABLE notx_other (a int);", "can contain only"},
		{"9202_drop", noTx + build + "DROP TABLE notx_r;", "can contain only"},
		{"9203_no_if_not_exists", noTx + "CREATE INDEX CONCURRENTLY notx_r_idx ON notx_r (a);", "can contain only"},
		{"9204_not_concurrent", noTx + "CREATE INDEX IF NOT EXISTS notx_r_idx ON notx_r (a);", "can contain only"},
		{"9205_schema", noTx + "CREATE INDEX CONCURRENTLY IF NOT EXISTS public.notx_r_idx ON notx_r (a);", "can contain only"},
		{"9206_quoted", noTx + `CREATE INDEX CONCURRENTLY IF NOT EXISTS "notx_r_idx" ON notx_r (a);`, "can contain only"},
		{"9207_open_quote", noTx + build + "-- 'a comment\nCREATE INDEX CONCURRENTLY IF NOT EXISTS notx_q_idx ON notx_r ((a || 'x));",
			"has no end"},
		{"9208_no_marker", build, "transaction block"},
		{"9209_marker_not_first", "-- Indexes.\n" + noTx + build, "transaction block"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := s.MigrateFS(ctx, fstest.MapFS{c.name + ".sql": {Data: []byte(c.src)}})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want an error with %q", err, c.want)
			}
			if migrationApplied(t, ctx, s, c.name) {
				t.Error("the store recorded the refused migration")
			}
			if _, ok := indexValid(t, ctx, s, "notx_r_idx"); ok {
				t.Error("the store ran a statement of the refused migration")
			}
		})
	}
	var tables int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE tablename IN ('notx_r', 'notx_other')`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 1 {
		t.Errorf("the refused migrations changed the tables: %d of notx_r and notx_other, want only notx_r", tables)
	}
}

// TestMigrationLockWithIndexBuild makes sure that a second migrator does not stop a
// concurrent index build. A session that waits for an advisory lock in PostgreSQL
// holds a snapshot, and CREATE INDEX CONCURRENTLY waits until each older snapshot
// ends. If the second migrator waits for the lock in PostgreSQL, the two sessions
// wait for each other. Then PostgreSQL stops one of them with a deadlock error.
//
// An open write transaction makes the build wait. Then the second migrator starts,
// and the write transaction ends. The two migrators must finish without an error.
func TestMigrationLockWithIndexBuild(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	if _, err := s.Pool().Exec(ctx, `CREATE TABLE notx_d (a int); INSERT INTO notx_d VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{
		"9301_notx_build.sql": {Data: []byte(noTx + `CREATE INDEX CONCURRENTLY IF NOT EXISTS notx_d_idx ON notx_d (a);`)},
	}
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `INSERT INTO notx_d VALUES (2)`); err != nil {
		t.Fatal(err)
	}

	mctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { _, err := s.MigrateFS(mctx, fsys); first <- err }()
	waitFor(t, ctx, s, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
		WHERE query LIKE 'CREATE INDEX CONCURRENTLY%notx_d_idx%' AND wait_event_type = 'Lock')`)
	go func() { _, err := s.MigrateFS(mctx, fsys); second <- err }()
	// The second migrator tries to get the lock. Before the fix, it waited for the
	// lock in PostgreSQL after some milliseconds.
	time.Sleep(500 * time.Millisecond)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for i, ch := range []chan error{first, second} {
		if err := <-ch; err != nil {
			t.Errorf("migrator %d: %v", i+1, err)
		}
	}
	if valid, ok := indexValid(t, ctx, s, "notx_d_idx"); !ok || !valid {
		t.Errorf("notx_d_idx: exists %v, valid %v, want a valid index", ok, valid)
	}
}

// TestSplitSQL makes sure that the statements of a migration without a transaction
// end only at a semicolon outside of comments, string constants and quoted
// identifiers.
func TestSplitSQL(t *testing.T) {
	for _, c := range []struct {
		src  string
		want []string
	}{
		{"", nil},
		{" ;\n; ", nil},
		{"SELECT 1; SELECT 2", []string{"SELECT 1", "SELECT 2"}},
		{"-- a; b\nSELECT 1;\n-- c;", []string{"SELECT 1"}},
		{"SELECT 1 -- a; b", []string{"SELECT 1"}},
		{"/* a; /* b; */ c; */ SELECT 1;", []string{"SELECT 1"}},
		{"SELECT 1/* a; */+ 2;", []string{"SELECT 1 + 2"}},
		{"SELECT 'a;b', 'it''s; x';", []string{"SELECT 'a;b', 'it''s; x'"}},
		{`SELECT "a;b" FROM "t""; x";`, []string{`SELECT "a;b" FROM "t""; x"`}},
		{"SELECT '--;' ; SELECT '/*'", []string{"SELECT '--;'", "SELECT '/*'"}},
	} {
		got, err := store.SplitSQL(c.src)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("SplitSQL(%q) = %q, %v, want %q", c.src, got, err, c.want)
		}
	}
	for _, src := range []string{"SELECT 'a", `SELECT "a`, "SELECT 1 /* a", "/* a /* b */"} {
		if got, err := store.SplitSQL(src); err == nil {
			t.Errorf("SplitSQL(%q) = %q, want an error", src, got)
		}
	}
}

// migrationApplied tells if schema_migrations has the version.
func migrationApplied(t *testing.T, ctx context.Context, s *store.Store, version string) bool {
	t.Helper()
	var ok bool
	if err := s.Pool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

// indexValid returns the state of an index: valid, and ok (true if the index exists).
func indexValid(t *testing.T, ctx context.Context, s *store.Store, name string) (valid, ok bool) {
	t.Helper()
	err := s.Pool().QueryRow(ctx, `SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)`, name).Scan(&valid)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return valid, true
}

// waitFor waits until the query returns true, for a maximum of 30 seconds.
func waitFor(t *testing.T, ctx context.Context, s *store.Store, query string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var ok bool
		if err := s.Pool().QueryRow(ctx, query).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no result after 30 seconds: %s", query)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
