package store

import (
	"context"
	"io/fs"
	"testing/fstest"
	"time"

	"github.com/oathid/oathid/migrations"
)

// NewQ returns queries that run on db. Tests use it to record the SQL text and the
// arguments of the queries.
func NewQ(db DBTX) *Q { return &Q{db: db} }

// SetCleanupBatches sets the batch size and the pause of the cleanup for the test. At
// the end of the test, it puts the previous values back. Do not use it in a parallel
// test.
func SetCleanupBatches(t interface{ Cleanup(func()) }, size int, pause time.Duration) {
	prevSize, prevPause := cleanupBatchSize, cleanupBatchPause
	cleanupBatchSize, cleanupBatchPause = size, pause
	t.Cleanup(func() { cleanupBatchSize, cleanupBatchPause = prevSize, prevPause })
}

// SetCleanupMaxBatches sets the maximum number of batches for one table in one run
// of the cleanup for the test. At the end of the test, it puts the previous value
// back. Do not use it in a parallel test.
func SetCleanupMaxBatches(t interface{ Cleanup(func()) }, n int) {
	prev := cleanupMaxBatches
	cleanupMaxBatches = n
	t.Cleanup(func() { cleanupMaxBatches = prev })
}

// SetCleanupTimeout sets the deadline of one batch of the cleanup for the test. At the
// end of the test, it puts the previous value back. Do not use it in a parallel test.
func SetCleanupTimeout(t interface{ Cleanup(func()) }, d time.Duration) {
	prev := cleanupBatchTimeout
	cleanupBatchTimeout = d
	t.Cleanup(func() { cleanupBatchTimeout = prev })
}

// MigrateFS applies the migrations of fsys that are not applied, as Migrate does
// with the migrations of the package migrations. The runner also gets the files of
// the package migrations. The database of a test has these migrations, and the
// runner refuses an applied migration without its file.
func (s *Store) MigrateFS(ctx context.Context, fsys fs.FS) ([]string, error) {
	all := fstest.MapFS{}
	for _, src := range []fs.FS{migrations.FS, fsys} {
		names, err := fs.Glob(src, "*.sql")
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			b, err := fs.ReadFile(src, name)
			if err != nil {
				return nil, err
			}
			all[name] = &fstest.MapFile{Data: b}
		}
	}
	return s.migrateFS(ctx, all, "")
}

// SplitSQL is splitSQL for the tests.
var SplitSQL = splitSQL

// IsolationLevel returns the isolation level of the transaction of q. Tests use it.
func (q *Q) IsolationLevel(ctx context.Context) (string, error) {
	var level string
	err := q.db.QueryRow(ctx, `SELECT current_setting('transaction_isolation')`).Scan(&level)
	return level, err
}

// SetAfterHostLock sets the function that runs after the lock of each host of a
// write of a tenant. At the end of the test, it puts the previous function back.
// Do not use it in a parallel test.
func SetAfterHostLock(t interface{ Cleanup(func()) }, f func()) {
	prev := afterHostLock
	afterHostLock = f
	t.Cleanup(func() { afterHostLock = prev })
}

// SetAfterHostCheck sets the function that runs between the check of the hosts of a
// tenant and the write. At the end of the test, it puts the previous function back.
// Do not use it in a parallel test.
func SetAfterHostCheck(t interface{ Cleanup(func()) }, f func()) {
	prev := afterHostCheck
	afterHostCheck = f
	t.Cleanup(func() { afterHostCheck = prev })
}
