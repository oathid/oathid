package store_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// TestDeleteExpired makes sure that the cleanup of the worker runs. It removes a risk
// signal after one day and keeps a new one. Before, PostgreSQL read the time
// parameter as an interval, and each cleanup stopped with an error.
func TestDeleteExpired(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	q := s.Q()
	ten := &store.Tenant{ID: "ten_clean", Slug: "clean", Name: "Clean", Issuer: "https://clean.example.com", UIURL: "https://clean.example.com/ui"}
	if err := q.CreateTenant(ctx, ten); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := q.InsertRiskSignal(ctx, ten.ID, "ip_submit", "192.0.2.1", "", now.Add(-25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := q.InsertRiskSignal(ctx, ten.ID, "ip_submit", "192.0.2.1", "", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := q.DeleteExpired(ctx, ten.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := q.DeleteExpiredIdempotency(ctx, now); err != nil {
		t.Fatal(err)
	}
	n, err := q.CountRiskSignals(ctx, ten.ID, "ip_submit", "192.0.2.1", now.Add(-48*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("risk signals after the cleanup: %d %v", n, err)
	}
}

// deleteRecorder counts the batch statements of the cleanup for each table. After
// each batch, it calls after with the table.
type deleteRecorder struct {
	store.DBTX
	mu      sync.Mutex
	deletes map[string]int
	after   func(table string)
	// fail is a table whose batches get an error, without a statement.
	fail string
	// slow is a table whose batches run a statement of 5 seconds.
	slow string
}

// errRow is a row with an error.
type errRow struct{ err error }

func (e errRow) Scan(...any) error { return e.err }

// batchTable returns the table of a batch statement of the cleanup, or "".
func batchTable(sql string) string {
	if !strings.HasPrefix(sql, "WITH batch AS (SELECT ctid FROM ") {
		return ""
	}
	return strings.Fields(strings.TrimPrefix(sql, "WITH batch AS (SELECT ctid FROM "))[0]
}

func (r *deleteRecorder) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if table := batchTable(sql); table == r.fail && table != "" {
		return errRow{err: errors.New("test failure")}
	}
	if table := batchTable(sql); table == r.slow && table != "" {
		return r.DBTX.QueryRow(ctx, `SELECT 1000::bigint, 0::bigint FROM pg_sleep(5)`)
	}
	row := r.DBTX.QueryRow(ctx, sql, args...)
	if table := batchTable(sql); table != "" {
		r.mu.Lock()
		r.deletes[table]++
		r.mu.Unlock()
		return afterRow{Row: row, fn: func() {
			if r.after != nil {
				r.after(table)
			}
		}}
	}
	return row
}

// afterRow calls fn after the scan of the row.
type afterRow struct {
	pgx.Row
	fn func()
}

func (a afterRow) Scan(dest ...any) error {
	err := a.Row.Scan(dest...)
	a.fn()
	return err
}

func (r *deleteRecorder) count(table string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.deletes[table]
}

// cleanupFixture makes a tenant with these rows:
//   - 7 expired risk signals (25 hours) and 2 new risk signals (1 hour)
//   - 4 expired stored idempotent responses (25 hours).
func cleanupFixture(t *testing.T) (*store.Store, *store.Tenant, time.Time) {
	t.Helper()
	ctx := context.Background()
	s := storetest.New(t)
	q := s.Q()
	ten := &store.Tenant{ID: "ten_batch", Slug: "batch", Name: "Batch", Issuer: "https://batch.example.com", UIURL: "https://batch.example.com/ui"}
	if err := q.CreateTenant(ctx, ten); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 0; i < 9; i++ {
		at := now.Add(-25 * time.Hour)
		if i >= 7 {
			at = now.Add(-time.Hour)
		}
		if err := q.InsertRiskSignal(ctx, ten.ID, "ip_submit", "192.0.2.1", "", at); err != nil {
			t.Fatal(err)
		}
	}
	for _, k := range []string{"a", "b", "c", "d"} {
		if _, err := s.Pool().Exec(ctx, `INSERT INTO idempotency_keys (scope, key, request_hash, status, body, created_at)
			VALUES ('test', $1, '\x00', 200, '\x00', $2)`, k, now.Add(-25*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	return s, ten, now
}

// TestDeleteExpiredBatches makes sure that the cleanup deletes in batches. The batch
// size is 3. Thus 7 expired risk signals take 3 statements (3, 3 and 1 rows), and 4
// expired idempotent responses take 2 statements. The new rows stay. A batch that
// deletes fewer rows than the batch size is the last batch.
func TestDeleteExpiredBatches(t *testing.T) {
	ctx := context.Background()
	store.SetCleanupBatches(t, 3, time.Millisecond)
	s, ten, now := cleanupFixture(t)
	rec := &deleteRecorder{DBTX: s.Pool(), deletes: map[string]int{}}
	q := store.NewQ(rec)
	if err := q.DeleteExpired(ctx, ten.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := q.DeleteExpiredIdempotency(ctx, now); err != nil {
		t.Fatal(err)
	}
	if n := rec.count("risk_signals"); n != 3 {
		t.Fatalf("DELETE statements for risk_signals: %d, want 3", n)
	}
	if n := rec.count("idempotency_keys"); n != 2 {
		t.Fatalf("DELETE statements for idempotency_keys: %d, want 2", n)
	}
	// A table without expired rows takes one statement.
	if n := rec.count("flows"); n != 1 {
		t.Fatalf("DELETE statements for flows: %d, want 1", n)
	}
	n, err := s.Q().CountRiskSignals(ctx, ten.ID, "ip_submit", "192.0.2.1", now.Add(-48*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("risk signals after the cleanup: %d %v", n, err)
	}
	var left int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM idempotency_keys WHERE scope = 'test'`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("idempotent responses after the cleanup: %d %v", left, err)
	}
}

// TestDeleteExpiredStops makes sure that the cleanup stops at the end of its context,
// also during the pause between two batches. It also makes sure that each batch has
// its own deadline.
func TestDeleteExpiredStops(t *testing.T) {
	store.SetCleanupBatches(t, 1, time.Minute)
	s, ten, now := cleanupFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The context ends after the first batch of risk_signals, thus during the pause
	// of one minute.
	rec := &deleteRecorder{DBTX: s.Pool(), deletes: map[string]int{}, after: func(table string) {
		if table == "risk_signals" {
			cancel()
		}
	}}
	start := time.Now()
	err := store.NewQ(rec).DeleteExpired(ctx, ten.ID, now)
	if !errors.Is(err, context.Canceled) || time.Since(start) > 30*time.Second {
		t.Fatalf("cleanup at the end of the context: %v after %v", err, time.Since(start))
	}
	// The tables after risk_signals got no batch.
	if n := rec.count("refresh_tokens"); n != 0 {
		t.Fatalf("batches after the end of the context: %d", n)
	}
	// The first batch of risk_signals ran: 1 of the 7 expired signals is gone.
	n, err := s.Q().CountRiskSignals(context.Background(), ten.ID, "ip_submit", "192.0.2.1", now.Add(-48*time.Hour))
	if err != nil || n != 8 {
		t.Fatalf("risk signals after the stop: %d %v", n, err)
	}

	// A batch that passes its deadline stops the cleanup with an error.
	store.SetCleanupTimeout(t, time.Nanosecond)
	err = s.Q().DeleteExpiredIdempotency(context.Background(), now)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cleanup after the deadline of a batch: %v", err)
	}
}

// TestDeleteExpiredLimits makes sure of two limits of one run. An error of one table
// does not stop the other tables. After the maximum number of batches, the rows that
// are left wait for the next run.
func TestDeleteExpiredLimits(t *testing.T) {
	ctx := context.Background()
	store.SetCleanupBatches(t, 3, time.Millisecond)
	s, ten, now := cleanupFixture(t)
	rec := &deleteRecorder{DBTX: s.Pool(), deletes: map[string]int{}, fail: "flows"}
	err := store.NewQ(rec).DeleteExpired(ctx, ten.ID, now)
	if err == nil || !strings.Contains(err.Error(), "cleanup of flows") {
		t.Fatalf("error of the flows: %v", err)
	}
	count := func() int {
		t.Helper()
		n, err := s.Q().CountRiskSignals(ctx, ten.ID, "ip_submit", "192.0.2.1", now.Add(-48*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 2 {
		t.Fatalf("risk signals after an error of a different table: %d, want 2", n)
	}

	s, ten, now = cleanupFixture(t)
	store.SetCleanupMaxBatches(t, 2)
	if err := s.Q().DeleteExpired(ctx, ten.ID, now); err != nil {
		t.Fatal(err)
	}
	// 2 batches of 3 rows: 1 expired signal and the 2 new signals are left.
	if n := count(); n != 3 {
		t.Fatalf("risk signals after the maximum number of batches: %d, want 3", n)
	}
	if err := s.Q().DeleteExpired(ctx, ten.ID, now); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("risk signals after the next run: %d, want 2", n)
	}
}

// TestDeleteExpiredBatchDeadline makes sure that the deadline of a batch cancels a
// statement that runs, and that the cleanup then continues with the next table.
func TestDeleteExpiredBatchDeadline(t *testing.T) {
	ctx := context.Background()
	store.SetCleanupBatches(t, 10, time.Millisecond)
	store.SetCleanupTimeout(t, 200*time.Millisecond)
	// Without the deadline, the slow table takes 2 batches of 5 seconds.
	store.SetCleanupMaxBatches(t, 2)
	s, ten, now := cleanupFixture(t)
	rec := &deleteRecorder{DBTX: s.Pool(), deletes: map[string]int{}, slow: "flows"}
	start := time.Now()
	err := store.NewQ(rec).DeleteExpired(ctx, ten.ID, now)
	if err == nil || !strings.Contains(err.Error(), "cleanup of flows") || time.Since(start) > 4*time.Second {
		t.Fatalf("cleanup with a slow batch: %v after %v", err, time.Since(start))
	}
	n, err := s.Q().CountRiskSignals(ctx, ten.ID, "ip_submit", "192.0.2.1", now.Add(-48*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("risk signals after a slow batch of a different table: %d %v", n, err)
	}
}
