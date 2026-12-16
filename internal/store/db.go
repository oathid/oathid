// Package store gives each module its PostgreSQL access. Only this package contains
// SQL. Each query of a tenant table has the tenant ID.
package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/oathid/oathid/migrations"
)

// Errors of the store.
var (
	// ErrNotFound tells that no row matched.
	ErrNotFound = errors.New("store: not found")
	// ErrDuplicate tells that a unique constraint stopped the write.
	ErrDuplicate = errors.New("store: duplicate")
	// ErrVersion tells that the version of the row is not the expected version.
	ErrVersion = errors.New("store: version mismatch")
	// ErrMigrationsChanged tells that the applied migrations of the database do not
	// agree with the migration files (verifyApplied).
	ErrMigrationsChanged = errors.New("the database does not agree with the migration files of this release")
)

// DBTX is a pool or a transaction.
type DBTX interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store holds the connection pool.
type Store struct {
	pool *pgxpool.Pool
}

// Q runs queries on a pool or in a transaction.
type Q struct {
	db DBTX
}

// Open connects to PostgreSQL.
func Open(ctx context.Context, url string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse database URL: %w", err)
	}
	cfg.ConnConfig.Tracer = queryTracer{}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect to the database: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Close closes the pool.
func (s *Store) Close() { s.pool.Close() }

// Ping does a check of the connection.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Q returns queries that run on the pool, without a transaction.
func (s *Store) Q() *Q { return &Q{db: s.pool} }

// readCommitted is the isolation level of each transaction of the store. The
// advisory locks of OathID serialize writes only in read committed. In repeatable
// read and serializable, a transaction gets its snapshot before the grant of the
// lock, thus it does not see the commit of the transaction that had the lock. Each
// transaction sets the level, because the default of the server can be different,
// and a connection pooler can refuse or ignore a startup parameter.
var readCommitted = pgx.TxOptions{IsoLevel: pgx.ReadCommitted}

// Tx runs fn in one transaction, in the isolation level read committed. If fn
// returns an error, the transaction rolls back.
func (s *Store) Tx(ctx context.Context, fn func(q *Q) error) error {
	return pgx.BeginTxFunc(ctx, s.pool, readCommitted, func(tx pgx.Tx) error {
		return fn(&Q{db: tx})
	})
}

// Pool returns the pool, for LISTEN and for tests.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Migrate applies the migrations that are not applied. First, it compares each
// applied migration with its file (verifyApplied). If they do not agree, it applies
// nothing and returns an error with ErrMigrationsChanged.
func (s *Store) Migrate(ctx context.Context) ([]string, error) {
	return s.MigrateTo(ctx, "")
}

// MigrateTo applies the migrations that are not applied, from the first migration
// to the migration with the number last (for example "0002"). If last is empty, it
// applies all migrations. Tests use it to make the schema of a previous release.
func (s *Store) MigrateTo(ctx context.Context, last string) ([]string, error) {
	return s.migrateFS(ctx, migrations.FS, last)
}

// migrateFS is MigrateTo with the migration files of fsys.
func (s *Store) migrateFS(ctx context.Context, fsys fs.FS, last string) ([]string, error) {
	names, err := fs.Glob(fsys, "*.sql")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	// The checksums of all files: an applied migration after last also has a file.
	sums, err := checksums(fsys, names)
	if err != nil {
		return nil, err
	}
	if last != "" {
		n := 0
		for n < len(names) && migrationNumber(names[n]) <= last {
			n++
		}
		if n == 0 || migrationNumber(names[n-1]) != last {
			return nil, fmt.Errorf("no migration has the number %q", last)
		}
		names = names[:n]
	}
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()
	// One migrator at a time.
	if err := lockMigrations(ctx, conn); err != nil {
		return nil, err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, migrationLockKey) //nolint:errcheck
	// The runner makes the table schema_migrations, not a migration file. The table
	// of a release before the checksums has no column checksum: then each of its rows
	// has no checksum, and verifyApplied refuses the database.
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now(), checksum text)`); err != nil {
		return nil, err
	}
	// Also with IF NOT EXISTS, only the owner of the table can do ALTER TABLE, and it
	// locks the table. Thus the runner adds the column only if it does not exist.
	var hasChecksum bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_attribute
		WHERE attrelid = 'schema_migrations'::regclass AND attname = 'checksum' AND NOT attisdropped)`).Scan(&hasChecksum); err != nil {
		return nil, err
	}
	if !hasChecksum {
		if _, err := conn.Exec(ctx, `ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum text`); err != nil {
			return nil, err
		}
	}
	if err := verifyApplied(ctx, conn, sums); err != nil {
		return nil, err
	}
	var applied []string
	for _, name := range names {
		version := strings.TrimSuffix(name, ".sql")
		var exists bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&exists); err != nil {
			return applied, err
		}
		if exists {
			continue
		}
		sql, err := fs.ReadFile(fsys, name)
		if err != nil {
			return applied, err
		}
		if noTransaction(sql) {
			if err := applyWithoutTx(ctx, conn, name, string(sql), sums[version]); err != nil {
				return applied, err
			}
			applied = append(applied, version)
			continue
		}
		err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("migration %s: %w", name, err)
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)`, version, sums[version])
			return err
		})
		if err != nil {
			return applied, err
		}
		applied = append(applied, version)
	}
	return applied, nil
}

// checksums returns the SHA-256 checksum (hexadecimal) of the bytes of each
// migration file of fsys, by version (the file name without ".sql").
func checksums(fsys fs.FS, names []string) (map[string]string, error) {
	out := make(map[string]string, len(names))
	for _, name := range names {
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		out[strings.TrimSuffix(name, ".sql")] = hex.EncodeToString(sum[:])
	}
	return out, nil
}

// recreateDatabase is the action of the operator after ErrMigrationsChanged.
const recreateDatabase = "Before release 1.0, a fix can change a migration file, and no upgrade path " +
	"applies such a change to a database. Make a new database, and then start OathID again"

// newerRelease is the action of the operator for an applied migration without a file.
const newerRelease = "If a newer release of OathID applied the file, run that release or a newer one, " +
	"and do not remove the database"

// verifyApplied compares each applied migration in schema_migrations with the
// migration files. The checksum of each row must be the checksum of its file
// (sums). It refuses the database with ErrMigrationsChanged in these cases:
//
//   - The file of an applied migration changed.
//   - An applied migration has no file, for example a file that a subsequent
//     release removed.
//   - An applied migration has no checksum: a release before the checksums applied
//     it. The runner cannot know if the file changed after that release, thus it
//     does not trust the file.
//
// The error names each file and its cause, and tells the operator to make a new
// database. For an applied migration without a file, it first tells the operator
// to run the newer release that applied the file. Possibly no such release exists.
func verifyApplied(ctx context.Context, conn *pgxpool.Conn, sums map[string]string) error {
	rows, err := conn.Query(ctx, `SELECT version, checksum FROM schema_migrations ORDER BY version`)
	if err != nil {
		return err
	}
	var changed, noFile, noChecksum []string
	for rows.Next() {
		var version string
		var sum *string
		if err := rows.Scan(&version, &sum); err != nil {
			rows.Close()
			return err
		}
		want, ok := sums[version]
		switch {
		case !ok:
			noFile = append(noFile, version+".sql")
		case sum == nil:
			noChecksum = append(noChecksum, version+".sql")
		case *sum != want:
			changed = append(changed, version+".sql")
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var causes []string
	for _, c := range []struct {
		cause string
		files []string
	}{
		{"the file changed", changed},
		{"no file", noFile},
		{"no checksum (applied by an earlier release)", noChecksum},
	} {
		if len(c.files) > 0 {
			causes = append(causes, c.cause+": "+strings.Join(c.files, ", "))
		}
	}
	if len(causes) == 0 {
		return nil
	}
	action := recreateDatabase
	if len(noFile) > 0 {
		action = newerRelease + ". " + action
	}
	return fmt.Errorf("%w: %s. %s", ErrMigrationsChanged, strings.Join(causes, "; "), action)
}

// LatestMigration returns the version of the last migration file of this release:
// the file name without ".sql".
func LatestMigration() string {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil || len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return strings.TrimSuffix(names[len(names)-1], ".sql")
}

// MigrationApplied tells if schema_migrations has the version. It runs one query on
// the primary key of a small table, thus its cost does not depend on the data.
func (q *Q) MigrationApplied(ctx context.Context, version string) (bool, error) {
	var ok bool
	err := q.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&ok)
	return ok, err
}

// migrationNumber returns the number of a migration file: "0002" for
// "0002_client_assertions.sql".
func migrationNumber(name string) string {
	n, _, _ := strings.Cut(strings.TrimSuffix(name, ".sql"), "_")
	return n
}

// maxSQLAttr is the maximum length of the SQL text in a span.
const maxSQLAttr = 2048

// queryTracer makes a db.query span for each query that runs in a traced
// operation: a request or an outbox job. A query without a parent span (for
// example the poll of the outbox worker) gets no span. The span has the SQL text
// without the arguments. It never has the argument values.
type queryTracer struct{}

const dbTracerName = "github.com/oathid/oathid/internal/store"

func (queryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !trace.SpanContextFromContext(ctx).IsValid() {
		return ctx
	}
	sql := data.SQL
	if len(sql) > maxSQLAttr {
		sql = sql[:maxSQLAttr]
	}
	ctx, span := otel.Tracer(dbTracerName).Start(ctx, "db.query",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attribute.String("db.system", "postgresql"), attribute.String("db.query.text", sql)))
	return context.WithValue(ctx, querySpanKey{}, span)
}

// querySpanKey holds the db.query span of TraceQueryStart. TraceQueryEnd ends
// only this span, never the parent span.
type querySpanKey struct{}

func (queryTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	span, ok := ctx.Value(querySpanKey{}).(trace.Span)
	if !ok {
		return
	}
	if data.Err != nil && !errors.Is(data.Err, pgx.ErrNoRows) {
		var pgErr *pgconn.PgError
		if errors.As(data.Err, &pgErr) {
			// The SQLSTATE code only: the message of the error can contain values.
			span.SetAttributes(attribute.String("db.response.status_code", pgErr.Code))
		}
		span.SetStatus(codes.Error, "query failed")
	}
	span.End()
}

// mapErr changes pgx errors into store errors.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return fmt.Errorf("%w: %s", ErrDuplicate, pgErr.ConstraintName)
	}
	return err
}

// one returns ErrNotFound if the command changed no row.
func one(tag pgconn.CommandTag, err error) error {
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
