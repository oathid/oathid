package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// migrationLockKey is the key of the advisory lock of the migrations.
const migrationLockKey = 727101

// migrationLockPause is the pause between two attempts to get the migration lock.
const migrationLockPause = 250 * time.Millisecond

// lockMigrations gets the session-level advisory lock of the migrations: one
// migrator at a time. It does not wait for the lock in PostgreSQL, because ctx cannot
// stop such a wait. It tries to get the lock, and tries again after a pause, until
// ctx ends.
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
