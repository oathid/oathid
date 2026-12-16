package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// release03313 is the folder with the migration files of release 0.33.13: a copy of
// the folder migrations of that release. Release 0.33.13 has migration files from
// fixes: 0002, 0003, 0008, 0009, 0011 and 0015. Before release 1.0, a fix changes the
// file that made the table or the column. Thus the current files put these changes
// into the files that made the tables, and the six files do not exist.
const release03313 = "testdata/schema-v0.33.13"

// applyRelease03313 applies the migration files of release 0.33.13 to the empty
// database of s. It records them as that release did, in a table schema_migrations
// without the column checksum. If checksums is true, it records them as release
// 0.34.0 did: with the SHA-256 checksum of each file. Release 0.34.0 has the same
// files.
//
// Two files of that release build indexes with CREATE
// INDEX CONCURRENTLY outside of a transaction. The test builds these indexes without
// CONCURRENTLY, in a transaction. CONCURRENTLY changes only the locks of the build,
// not the index.
func applyRelease03313(t *testing.T, ctx context.Context, s *store.Store, checksums bool) {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(release03313, "*.sql"))
	if err != nil || len(names) != 15 {
		t.Fatalf("the files of release 0.33.13: %v %v", names, err)
	}
	sort.Strings(names)
	table := `CREATE TABLE schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`
	if checksums {
		table = `CREATE TABLE schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now(),
			checksum text)`
	}
	if _, err := s.Pool().Exec(ctx, table); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		sql := strings.ReplaceAll(string(b), "INDEX CONCURRENTLY IF NOT EXISTS", "INDEX IF NOT EXISTS")
		version := strings.TrimSuffix(filepath.Base(name), ".sql")
		if err := pgx.BeginFunc(ctx, s.Pool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, sql); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if checksums {
				sum := sha256.Sum256(b)
				_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)`,
					version, hex.EncodeToString(sum[:]))
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, version)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// schemaOf gives the schema of the database of s, one line for each item:
// each relation, column, constraint and index. The lines name the type, the
// collation, the default and the NOT NULL of each column, and the definition of
// each constraint and index. The table schema_migrations is not in the lines: the
// runner makes it.
func schemaOf(t *testing.T, ctx context.Context, s *store.Store) map[string]string {
	t.Helper()
	out := map[string]string{}
	add := func(query string) {
		t.Helper()
		rows, err := s.Pool().Query(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		pairs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) ([2]string, error) {
			var p [2]string
			err := r.Scan(&p[0], &p[1])
			return p, err
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range pairs {
			if _, ok := out[p[0]]; ok {
				t.Fatalf("two items %s", p[0])
			}
			out[p[0]] = p[1]
		}
	}
	add(`SELECT 'relation ' || c.relname, c.relkind::text FROM pg_class c
		WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind <> 'i'
		AND c.relname <> 'schema_migrations'`)
	add(`SELECT 'column ' || c.relname || '.' || a.attname,
		format('%s attnum=%s type=%s collation=%s not_null=%s default=%s', c.relname, a.attnum,
			format_type(a.atttypid, a.atttypmod), coalesce(co.collname, ''), a.attnotnull,
			coalesce(pg_get_expr(d.adbin, d.adrelid), ''))
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		LEFT JOIN pg_collation co ON co.oid = a.attcollation
		LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
		WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind = 'r'
		AND c.relname <> 'schema_migrations' AND a.attnum > 0 AND NOT a.attisdropped`)
	add(`SELECT 'constraint ' || conrelid::regclass::text || '.' || conname,
		format('type=%s validated=%s %s', contype, convalidated, pg_get_constraintdef(oid))
		FROM pg_constraint WHERE connamespace = current_schema()::regnamespace AND conrelid <> 0
		AND conrelid <> 'schema_migrations'::regclass`)
	add(`SELECT 'index ' || indexname, indexdef FROM pg_indexes
		WHERE schemaname = current_schema() AND tablename <> 'schema_migrations'`)
	return out
}

// TestSchemaOfMigrationFiles compares the schema of the current migration files with
// the schema of the files of release 0.33.13. The two must be the same, except the
// intended differences:
//
//   - identifiers_source_check is valid. Release 0.33.13 added it with NOT VALID to
//     a table with rows.
//   - refresh_tokens_client_idx and auth_requests_client_idx are new (issue #260).
func TestSchemaOfMigrationFiles(t *testing.T) {
	ctx := context.Background()
	current := storetest.NewWith(t, storetest.Options{NoMigrations: true})
	if _, err := current.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	earlier := storetest.NewWith(t, storetest.Options{NoMigrations: true})
	applyRelease03313(t, ctx, earlier, false)

	intended := []string{"constraint identifiers.identifiers_source_check",
		"index refresh_tokens_client_idx", "index auth_requests_client_idx"}
	got, want := schemaOf(t, ctx, current), schemaOf(t, ctx, earlier)
	if len(got) < 300 {
		t.Fatalf("the schema has %d items: the test cannot find a fault", len(got))
	}
	var diffs []string
	for _, k := range sortedKeys(got, want) {
		if got[k] == want[k] {
			continue
		}
		if slices.Contains(intended, k) {
			continue
		}
		diffs = append(diffs, fmt.Sprintf("%s:\n  current: %q\n  0.33.13: %q", k, got[k], want[k]))
	}
	if len(diffs) > 0 {
		t.Fatalf("the schema of the migration files is not the schema of release 0.33.13:\n%s", strings.Join(diffs, "\n"))
	}
	// Each intended difference exists, thus the list has no unnecessary entry.
	for _, k := range intended {
		if got[k] == want[k] {
			t.Errorf("%s is the same in the two schemas: remove it from the intended differences", k)
		}
	}
	if c := got["constraint identifiers.identifiers_source_check"]; !strings.Contains(c, "validated=t ") ||
		strings.Contains(c, "NOT VALID") {
		t.Errorf("identifiers_source_check: %s, want a valid constraint", c)
	}
}

// sortedKeys returns the keys of the two maps, each key one time, in order.
func sortedKeys(a, b map[string]string) []string {
	var out []string
	for _, m := range []map[string]string{a, b} {
		for k := range m {
			if !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

// TestUpgradeFromRelease03313 makes sure that the runner refuses a database of
// release 0.33.13 or 0.34.0. These releases have the same migration files. The table
// schema_migrations of release 0.33.13 has no checksums, and the table of release
// 0.34.0 has the checksums of the files. The two have the versions of the removed
// files. The error names each cause and tells the operator to make a new database. A
// removed file or a file without a checksum does not tell the operator to keep the
// database for a newer release. A changed file tells it, because the runner cannot
// know if a newer release made the database. The runner applies nothing.
func TestUpgradeFromRelease03313(t *testing.T) {
	removed := "removed file: 0002_client_assertions.sql, 0003_id_collation.sql, 0008_erasure_indexes.sql, " +
		"0009_identifier_origin.sql, 0011_identifier_verified_index.sql, 0015_api_key_all_tenants.sql"
	for _, c := range []struct {
		release   string
		checksums bool
		want      []string
		newer     bool
	}{
		{"0.33.13", false, []string{removed,
			"no checksum (applied by an earlier release): 0001_init.sql, 0004_session_methods.sql"}, false},
		{"0.34.0", true, []string{removed, "the file changed: 0001_init.sql, 0006_devices.sql, 0007_native_apps.sql;"}, true},
	} {
		t.Run(c.release, func(t *testing.T) {
			ctx := context.Background()
			s := storetest.NewWith(t, storetest.Options{NoMigrations: true})
			applyRelease03313(t, ctx, s, c.checksums)
			before := migrationCount(t, ctx, s)
			applied, err := s.Migrate(ctx)
			if !errors.Is(err, store.ErrMigrationsChanged) || len(applied) > 0 {
				t.Fatalf("applied %v, error %v, want ErrMigrationsChanged", applied, err)
			}
			for _, w := range append(c.want, "Make a new database") {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("the error %q does not contain %q", err, w)
				}
			}
			if strings.Contains(err.Error(), "no file:") {
				t.Errorf("the error %q names a file without a file", err)
			}
			if got := strings.Contains(err.Error(), "do not remove the database"); got != c.newer {
				t.Errorf("the error %q: the text for a newer release is %v, want %v", err, got, c.newer)
			}
			if c.checksums && strings.Contains(err.Error(), "no checksum") {
				t.Errorf("the error %q names a file without a checksum", err)
			}
			if n := migrationCount(t, ctx, s); n != before {
				t.Fatalf("schema_migrations has %d rows, want %d", n, before)
			}
		})
	}
}
