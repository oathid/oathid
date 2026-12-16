package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/migrations"
)

// migrationCount returns the number of rows of schema_migrations.
func migrationCount(t *testing.T, ctx context.Context, s *store.Store) int {
	t.Helper()
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// expectRefused makes sure that err refuses the database: ErrMigrationsChanged,
// with each text of want and the action to make a new database.
func expectRefused(t *testing.T, what string, err error, want ...string) {
	t.Helper()
	if !errors.Is(err, store.ErrMigrationsChanged) {
		t.Fatalf("%s: error %v, want ErrMigrationsChanged", what, err)
	}
	for _, w := range append(want, "Make a new database") {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("%s: the error %q does not contain %q", what, err, w)
		}
	}
}

// TestMigrationChecksums makes sure that the runner records the SHA-256 checksum of
// each migration file, and that a second start with the same files passes.
func TestMigrationChecksums(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil || len(names) == 0 {
		t.Fatalf("migration files: %v %v", names, err)
	}
	for _, name := range names {
		b, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		var got string
		if err := s.Pool().QueryRow(ctx, `SELECT checksum FROM schema_migrations WHERE version = $1`,
			strings.TrimSuffix(name, ".sql")).Scan(&got); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != hex.EncodeToString(sum[:]) {
			t.Fatalf("%s: checksum %q, want the SHA-256 checksum of the file", name, got)
		}
	}
	if applied, err := s.Migrate(ctx); err != nil || len(applied) > 0 {
		t.Fatalf("second start: applied %v, error %v", applied, err)
	}
}

// TestMigrationChangedFile makes sure that the runner refuses a database if the file
// of an applied migration changed. The error names the file. The runner applies
// nothing: a new migration file stays not applied.
func TestMigrationChangedFile(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	if _, err := s.Pool().Exec(ctx, `UPDATE schema_migrations SET checksum = $1 WHERE version = '0005_consents'`,
		strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	_, err := s.Migrate(ctx)
	// Possibly a newer release made the database: the error tells that case first.
	expectRefused(t, "changed file", err, "the file changed: 0005_consents.sql", "do not remove the database")
	if strings.Contains(err.Error(), "0001_init.sql") {
		t.Fatalf("the error names a file that did not change: %v", err)
	}

	applied, err := s.MigrateFS(ctx, fstest.MapFS{"9901_new.sql": {Data: []byte(`CREATE TABLE checksum_new (a int);`)}})
	expectRefused(t, "changed file with a new migration", err, "0005_consents.sql")
	if len(applied) > 0 || migrationApplied(t, ctx, s, "9901_new") {
		t.Fatalf("the runner applied %v after the refusal", applied)
	}
}

// TestMigrationMissingFile makes sure that the runner refuses a database with an
// applied migration that has no file. For example, a subsequent release removed the
// file.
func TestMigrationMissingFile(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	if _, err := s.Pool().Exec(ctx, `INSERT INTO schema_migrations (version, checksum) VALUES ('0099_removed', $1)`,
		strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	_, err := s.Migrate(ctx)
	// Possibly a newer release made the database: the error tells that case first.
	expectRefused(t, "missing file", err, "no file: 0099_removed.sql", "run that release or a newer one")
}

// TestMigrationEarlierRelease makes sure that the runner refuses a database of a
// release before the checksums. Its table schema_migrations has no column checksum.
// The runner adds the column and keeps the rows, but it does not trust the files. A
// fix possibly changed a file after that release. The error tells the operator to
// make a new database. A row without a checksum in a table with the column gets the same
// refusal.
func TestMigrationEarlierRelease(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	before := migrationCount(t, ctx, s)
	if _, err := s.Pool().Exec(ctx, `ALTER TABLE schema_migrations DROP COLUMN checksum`); err != nil {
		t.Fatal(err)
	}
	_, err := s.Migrate(ctx)
	expectRefused(t, "earlier release", err, "no checksum", "0001_init.sql", "0014_saml_assertions.sql")
	if n := migrationCount(t, ctx, s); n != before {
		t.Fatalf("schema_migrations has %d rows, want %d", n, before)
	}
	// The second start gives the same refusal: the runner does not fill the checksums.
	_, err = s.Migrate(ctx)
	expectRefused(t, "earlier release, second start", err, "no checksum", "0001_init.sql")

	s = storetest.New(t)
	if _, err := s.Pool().Exec(ctx, `UPDATE schema_migrations SET checksum = NULL WHERE version = '0006_devices'`); err != nil {
		t.Fatal(err)
	}
	_, err = s.Migrate(ctx)
	expectRefused(t, "row without a checksum", err, "no checksum (applied by an earlier release): 0006_devices.sql")
}
