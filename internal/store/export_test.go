package store

import (
	"context"
	"io/fs"
	"time"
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
// with the migrations of the package migrations.
func (s *Store) MigrateFS(ctx context.Context, fsys fs.FS) ([]string, error) {
	return s.migrateFS(ctx, fsys, "")
}

// SplitSQL is splitSQL for the tests.
var SplitSQL = splitSQL
