package store

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// migrationLockKey is the key of the advisory lock of the migrations.
const migrationLockKey = 727101

// migrationLockPause is the pause between two attempts to get the migration lock.
const migrationLockPause = 250 * time.Millisecond

// lockMigrations gets the session-level advisory lock of the migrations. It does not
// wait for the lock in PostgreSQL. A session that waits for an advisory lock holds a
// snapshot, and CREATE INDEX CONCURRENTLY waits until each older snapshot ends. Then
// the build waits for the session, and the session waits for the lock of the build.
// PostgreSQL stops one of them with a deadlock error. Thus lockMigrations tries to
// get the lock, and tries again after a pause, without a transaction.
func lockMigrations(ctx context.Context, conn *pgxpool.Conn) error {
	for {
		var ok bool
		if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, migrationLockKey).Scan(&ok); err != nil {
			return err
		}
		if ok {
			return nil
		}
		t := time.NewTimer(migrationLockPause)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// noTransactionMarker is the first line of a migration that runs without a
// transaction. See the documentation of the package migrations.
const noTransactionMarker = "-- oathid:no-transaction"

// noTransaction tells if the first line of the migration is noTransactionMarker.
func noTransaction(src []byte) bool {
	line, _, _ := strings.Cut(string(src), "\n")
	return strings.TrimSpace(line) == noTransactionMarker
}

// createIndexRe matches the only statement that a migration without a transaction
// can contain. The index name is a lowercase name without quotes and without a
// schema.
var createIndexRe = regexp.MustCompile(
	`^(?i:CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS)\s+([a-z_][a-z0-9_]*)\s+(?i:ON)\s`)

// indexBuild is one statement of a migration without a transaction.
type indexBuild struct {
	sql   string
	index string
}

// indexBuilds returns the statements of a migration without a transaction. Each
// statement must be CREATE [UNIQUE] INDEX CONCURRENTLY IF NOT EXISTS. Thus each
// statement can run again after a failure.
func indexBuilds(src string) ([]indexBuild, error) {
	stmts, err := splitSQL(src)
	if err != nil {
		return nil, err
	}
	out := make([]indexBuild, 0, len(stmts))
	for i, st := range stmts {
		m := createIndexRe.FindStringSubmatch(st)
		if m == nil {
			return nil, fmt.Errorf("statement %d: a migration without a transaction can contain only "+
				"CREATE INDEX CONCURRENTLY IF NOT EXISTS statements", i+1)
		}
		out = append(out, indexBuild{sql: st, index: m[1]})
	}
	return out, nil
}

// applyWithoutTx applies a migration that has the marker noTransactionMarker. It
// runs each statement alone, without a transaction, because PostgreSQL cannot build
// an index concurrently in a transaction. It records the migration only after all
// statements pass.
//
// After a build stops (for example after an error, a cancel or the end of the
// process), the index can stay, and it is invalid. PostgreSQL does not use an
// invalid index, but it can update it at each write, and IF NOT EXISTS does not
// build it again. Thus applyWithoutTx drops an invalid index with the name of the
// statement before it runs the statement. The migration lock makes sure that no
// other migrator builds that index at the same time. checksum is the checksum of
// the file for schema_migrations.
func applyWithoutTx(ctx context.Context, conn *pgxpool.Conn, name, src, checksum string) error {
	builds, err := indexBuilds(src)
	if err != nil {
		return fmt.Errorf("migration %s: %w", name, err)
	}
	for _, b := range builds {
		var invalid bool
		err := conn.QueryRow(ctx, `SELECT NOT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)`, b.index).Scan(&invalid)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("migration %s: index %s: %w", name, b.index, err)
		}
		if invalid {
			if _, err := conn.Exec(ctx, `DROP INDEX CONCURRENTLY IF EXISTS `+pgx.Identifier{b.index}.Sanitize()); err != nil {
				return fmt.Errorf("migration %s: drop the invalid index %s: %w", name, b.index, err)
			}
		}
		if _, err := conn.Exec(ctx, b.sql); err != nil {
			return fmt.Errorf("migration %s: index %s: %w", name, b.index, err)
		}
		// IF NOT EXISTS also skips the statement if a table or a view has the name.
		var valid bool
		err = conn.QueryRow(ctx, `SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)`, b.index).Scan(&valid)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !valid) {
			return fmt.Errorf("migration %s: %s is not a valid index after the build: "+
				"a different relation can have this name", name, b.index)
		}
		if err != nil {
			return fmt.Errorf("migration %s: index %s: %w", name, b.index, err)
		}
	}
	_, err = conn.Exec(ctx, `INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)`,
		strings.TrimSuffix(name, ".sql"), checksum)
	return err
}

// splitSQL splits src into statements at each semicolon that is not in a comment, a
// string constant or a quoted identifier. It removes the comments and the spaces at
// the start and at the end of each statement. It returns no empty statement. It
// does not know dollar quotes and escape string constants (E'...').
func splitSQL(src string) ([]string, error) {
	var (
		out   []string
		cur   strings.Builder
		flush = func() {
			if st := strings.TrimSpace(cur.String()); st != "" {
				out = append(out, st)
			}
			cur.Reset()
		}
	)
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '-' && strings.HasPrefix(src[i:], "--"):
			end := strings.IndexByte(src[i:], '\n')
			if end < 0 {
				i = len(src)
			} else {
				i += end
			}
			cur.WriteByte(' ')
		case c == '/' && strings.HasPrefix(src[i:], "/*"):
			// Block comments can nest.
			depth := 0
			j := i
			for ; j < len(src); j++ {
				if strings.HasPrefix(src[j:], "/*") {
					depth++
					j++
				} else if strings.HasPrefix(src[j:], "*/") {
					depth--
					j++
					if depth == 0 {
						break
					}
				}
			}
			if depth != 0 {
				return nil, errors.New("a block comment has no end")
			}
			i = j
			cur.WriteByte(' ')
		case c == '\'' || c == '"':
			// A doubled quote in the text closes the text and opens it again.
			end := strings.IndexByte(src[i+1:], c)
			if end < 0 {
				return nil, fmt.Errorf("a quoted text (%c) has no end", c)
			}
			cur.WriteString(src[i : i+end+2])
			i += end + 1
		case c == ';':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return out, nil
}
