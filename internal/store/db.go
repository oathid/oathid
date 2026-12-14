// Package store gives each module its PostgreSQL access. Only this package contains
// SQL. Each query of a tenant table has the tenant ID.
package store

import (
	"context"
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

// Tx runs fn in one transaction. If fn returns an error, the transaction rolls back.
func (s *Store) Tx(ctx context.Context, fn func(q *Q) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return fn(&Q{db: tx})
	})
}

// Pool returns the pool, for LISTEN and for tests.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Migrate applies the migrations that are not applied.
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
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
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
			if err := applyWithoutTx(ctx, conn, name, string(sql)); err != nil {
				return applied, err
			}
			applied = append(applied, version)
			continue
		}
		err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("migration %s: %w", name, err)
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, version)
			return err
		})
		if err != nil {
			return applied, err
		}
		applied = append(applied, version)
	}
	return applied, nil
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
