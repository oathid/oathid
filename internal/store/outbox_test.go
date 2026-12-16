package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// outboxEntry adds a pending entry of the kind to the outbox and returns its ID.
func outboxEntry(t *testing.T, s *store.Store, tenantID, kind string) string {
	t.Helper()
	e := &store.OutboxEntry{TenantID: tenantID, ID: id.New(id.Outbox), Kind: kind, Payload: json.RawMessage(`{"to": "+442079460000"}`)}
	if err := s.Q().InsertOutbox(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	return e.ID
}

// outboxRow reads the state of an entry. found is false if the entry is not in the
// outbox.
func outboxRow(t *testing.T, s *store.Store, tenantID, entryID string) (next time.Time, attempts int, delivered, found bool) {
	t.Helper()
	var at *time.Time
	err := s.Pool().QueryRow(context.Background(), `SELECT next_attempt_at, attempts, delivered_at FROM outbox
		WHERE tenant_id = $1 AND id = $2`, tenantID, entryID).Scan(&next, &attempts, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, 0, false, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return next, attempts, at != nil, true
}

// TestOutboxClaimLease makes sure that a claim of the outbox gives each entry a lease.
// Only the current claim of an entry can start its delivery, record its result or
// end the claim. A claim of a worker that stopped ends with its lease. Then a
// different claim gets the entry, and the first claim changes nothing.
func TestOutboxClaimLease(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	q := s.Q()
	const tid = "ten_box"
	if err := q.CreateTenant(ctx, &store.Tenant{ID: tid, Slug: "box", Name: "Box", Issuer: "https://box.example.com",
		UIURL: "https://box.example.com/ui"}); err != nil {
		t.Fatal(err)
	}
	first := outboxEntry(t, s, tid, store.OutboxSMS)
	second := outboxEntry(t, s, tid, store.OutboxSMS)
	makeDue(t, s, tid)

	const lease = 500 * time.Millisecond
	old, err := q.ClaimOutbox(ctx, tid, lease, 20)
	if err != nil || len(old) != 2 || old[0].ID != first || old[1].ID != second || old[0].Attempts != 0 {
		t.Fatalf("claim %+v %v", old, err)
	}
	if next, _, _, _ := outboxRow(t, s, tid, first); !next.Equal(old[0].NextAttemptAt) {
		t.Fatalf("lease end %v, claim %v", next, old[0].NextAttemptAt)
	}
	// While the lease holds, no claim gets the entries.
	if got, err := q.ClaimOutbox(ctx, tid, lease, 20); err != nil || len(got) != 0 {
		t.Fatalf("claim during the lease %+v %v", got, err)
	}
	// The worker of the first claim stops. When the lease ends, a new claim gets the
	// entries, with a lease end after the first lease end.
	time.Sleep(lease + 100*time.Millisecond)
	cur, err := q.ClaimOutbox(ctx, tid, time.Minute, 20)
	if err != nil || len(cur) != 2 || !cur[0].NextAttemptAt.After(old[0].NextAttemptAt) {
		t.Fatalf("claim after the lease %+v %v", cur, err)
	}
	// The first claim cannot start a delivery, record a result or end the claim.
	if _, err := q.StartOutboxDelivery(ctx, old[0], time.Hour); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("start with the first claim: %v", err)
	}
	if err := q.MarkOutboxDelivered(ctx, old[0], time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delivered with the first claim: %v", err)
	}
	if err := q.MarkOutboxRetry(ctx, old[1], "late", time.Second, false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("retry with the first claim: %v", err)
	}
	if err := q.ReleaseOutbox(ctx, old[1]); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("release with the first claim: %v", err)
	}
	for _, e := range cur {
		next, attempts, delivered, found := outboxRow(t, s, tid, e.ID)
		if !found || delivered || attempts != 0 || !next.Equal(e.NextAttemptAt) {
			t.Fatalf("entry %s after the first claim: next=%v attempts=%d delivered=%v found=%v", e.ID, next, attempts, delivered, found)
		}
	}

	// The start of the delivery never makes the lease shorter.
	started, err := q.StartOutboxDelivery(ctx, cur[0], time.Millisecond)
	if err != nil || !started.NextAttemptAt.Equal(cur[0].NextAttemptAt) || string(started.Payload) != `{"to": "+442079460000"}` {
		t.Fatalf("start %+v %v", started, err)
	}
	started, err = q.StartOutboxDelivery(ctx, started, time.Hour)
	if err != nil || !started.NextAttemptAt.After(cur[0].NextAttemptAt) {
		t.Fatalf("start %+v %v", started, err)
	}
	if err := q.MarkOutboxDelivered(ctx, started, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, attempts, delivered, _ := outboxRow(t, s, tid, first); !delivered || attempts != 1 {
		t.Fatalf("delivered entry: attempts=%d delivered=%v", attempts, delivered)
	}

	// The end of a claim without a result makes the entry due immediately, with the
	// same attempts.
	if err := q.ReleaseOutbox(ctx, cur[1]); err != nil {
		t.Fatal(err)
	}
	again, err := q.ClaimOutbox(ctx, tid, time.Minute, 20)
	if err != nil || len(again) != 1 || again[0].ID != second || again[0].Attempts != 0 {
		t.Fatalf("claim after the release %+v %v", again, err)
	}
	if err := q.MarkOutboxRetry(ctx, cur[1], "late", time.Second, false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("retry with the released claim: %v", err)
	}

	// An erasure removes the second entry during its delivery. The result write
	// changes nothing, and it does not add the entry again.
	if _, err := s.Pool().Exec(ctx, `DELETE FROM outbox WHERE tenant_id = $1 AND id = $2`, tid, second); err != nil {
		t.Fatal(err)
	}
	if err := q.MarkOutboxRetry(ctx, again[0], "the gateway refused the message", time.Second, false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("retry of a removed entry: %v", err)
	}
	if err := q.MarkOutboxDelivered(ctx, again[0], time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delivered of a removed entry: %v", err)
	}
	if _, _, _, found := outboxRow(t, s, tid, second); found {
		t.Fatal("the result write added the removed entry again")
	}
}

// TestOutboxClaimSkipsKinds makes sure that the claim does not get the entries of the
// kinds that the worker keeps in the outbox. The claim also does not change these
// entries.
func TestOutboxClaimSkipsKinds(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	q := s.Q()
	const tid = "ten_skip"
	if err := q.CreateTenant(ctx, &store.Tenant{ID: tid, Slug: "skip", Name: "Skip", Issuer: "https://skip.example.com",
		UIURL: "https://skip.example.com/ui"}); err != nil {
		t.Fatal(err)
	}
	email := outboxEntry(t, s, tid, store.OutboxEmail)
	sms := outboxEntry(t, s, tid, store.OutboxSMS)
	makeDue(t, s, tid)
	before, _, _, _ := outboxRow(t, s, tid, email)
	got, err := q.ClaimOutbox(ctx, tid, time.Minute, 20, store.OutboxEmail)
	if err != nil || len(got) != 1 || got[0].ID != sms {
		t.Fatalf("claim %+v %v", got, err)
	}
	if after, _, _, _ := outboxRow(t, s, tid, email); !after.Equal(before) {
		t.Fatalf("the claim changed the skipped entry: %v, before %v", after, before)
	}
}

// makeDue makes the entries of the tenant due 1 second before the time of the
// database.
func makeDue(t *testing.T, s *store.Store, tenantID string) {
	t.Helper()
	if _, err := s.Pool().Exec(context.Background(), `UPDATE outbox SET next_attempt_at = now() - interval '1 second'
		WHERE tenant_id = $1`, tenantID); err != nil {
		t.Fatal(err)
	}
}

// boxTenant makes a tenant for the outbox tests.
func boxTenant(t *testing.T, s *store.Store, tenantID string) {
	t.Helper()
	slug := strings.ReplaceAll(strings.TrimPrefix(tenantID, "ten_"), "_", "-")
	if err := s.Q().CreateTenant(context.Background(), &store.Tenant{ID: tenantID, Slug: slug, Name: slug,
		Issuer: "https://" + slug + ".example.com", UIURL: "https://" + slug + ".example.com/ui"}); err != nil {
		t.Fatal(err)
	}
}

// claimResult is the result of a claim in a goroutine.
type claimResult struct {
	entries []*store.OutboxEntry
	err     error
}

// TestOutboxClaimsDoNotOverlap makes sure that two claims at the same time get
// different entries. The second claim does not wait for the locks of the first
// claim.
func TestOutboxClaimsDoNotOverlap(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	const tid = "ten_overlap"
	boxTenant(t, s, tid)
	for range 5 {
		outboxEntry(t, s, tid, store.OutboxSMS)
	}
	makeDue(t, s, tid)

	// The first claim holds the locks of its entries until the commit.
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	first, err := store.NewQ(tx).ClaimOutbox(ctx, tid, time.Minute, 3)
	if err != nil || len(first) != 3 {
		t.Fatalf("first claim %+v %v", first, err)
	}
	done := make(chan claimResult, 1)
	go func() {
		entries, err := s.Q().ClaimOutbox(ctx, tid, time.Minute, 5)
		done <- claimResult{entries, err}
	}()
	var second claimResult
	beforeCommit := true
	select {
	case second = <-done:
	case <-time.After(2 * time.Second):
		beforeCommit = false
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if !beforeCommit {
		second = <-done
	}
	if !beforeCommit {
		t.Error("the second claim waited for the locks of the first claim")
	}
	if second.err != nil || len(second.entries) != 2 {
		t.Fatalf("second claim %+v %v", second.entries, second.err)
	}
	for _, a := range first {
		for _, b := range second.entries {
			if a.ID == b.ID {
				t.Fatalf("the two claims got the entry %s", a.ID)
			}
		}
	}
}

// TestOutboxStartAgainstANewClaim makes sure that only one worker holds an entry. The
// start of a delivery with an expired claim and a new claim of the entry occur at the
// same time.
func TestOutboxStartAgainstANewClaim(t *testing.T) {
	for _, startFirst := range []bool{false, true} {
		name := "the new claim locks first"
		if startFirst {
			name = "the start locks first"
		}
		t.Run(name, func(t *testing.T) {
			s := storetest.New(t)
			ctx := context.Background()
			q := s.Q()
			const tid = "ten_race"
			boxTenant(t, s, tid)
			outboxEntry(t, s, tid, store.OutboxSMS)
			makeDue(t, s, tid)
			const lease = 300 * time.Millisecond
			old, err := q.ClaimOutbox(ctx, tid, lease, 20)
			if err != nil || len(old) != 1 {
				t.Fatalf("claim %+v %v", old, err)
			}
			time.Sleep(lease + 100*time.Millisecond)

			tx, err := s.Pool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx) //nolint:errcheck
			txq := store.NewQ(tx)
			if startFirst {
				// The worker of the expired claim starts the delivery and holds the lock.
				if _, err := txq.StartOutboxDelivery(ctx, old[0], time.Minute); err != nil {
					t.Fatalf("start: %v", err)
				}
				done := make(chan claimResult, 1)
				go func() {
					entries, err := q.ClaimOutbox(ctx, tid, time.Minute, 20)
					done <- claimResult{entries, err}
				}()
				var got claimResult
				select {
				case got = <-done:
				case <-time.After(2 * time.Second):
					_ = tx.Commit(ctx)
					got = <-done
					t.Errorf("the new claim waited for the lock of the start")
				}
				if err := tx.Commit(ctx); err != nil && !strings.Contains(err.Error(), "closed") {
					t.Fatal(err)
				}
				if got.err != nil || len(got.entries) != 0 {
					t.Fatalf("the new claim got %+v %v: two workers hold the entry", got.entries, got.err)
				}
				return
			}
			// A different worker claims the entry and holds the lock.
			cur, err := txq.ClaimOutbox(ctx, tid, time.Minute, 20)
			if err != nil || len(cur) != 1 {
				t.Fatalf("new claim %+v %v", cur, err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := q.StartOutboxDelivery(ctx, old[0], time.Minute)
				done <- err
			}()
			time.Sleep(200 * time.Millisecond)
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("start with the old claim: %v: two workers hold the entry", err)
			}
			if _, err := q.StartOutboxDelivery(ctx, cur[0], time.Minute); err != nil {
				t.Fatalf("start with the new claim: %v", err)
			}
		})
	}
}

// TestOutboxLeaseUsesTheTimeOfTheStatement makes sure that each claim in one
// transaction gets a different lease end. The lease of a start that waits for a lock
// starts after the wait.
func TestOutboxLeaseUsesTheTimeOfTheStatement(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	const tid = "ten_clock"
	boxTenant(t, s, tid)
	id := outboxEntry(t, s, tid, store.OutboxSMS)
	makeDue(t, s, tid)

	err := s.Tx(ctx, func(q *store.Q) error {
		first, err := q.ClaimOutbox(ctx, tid, time.Minute, 20)
		if err != nil || len(first) != 1 {
			t.Fatalf("claim %+v %v", first, err)
		}
		if err := q.ReleaseOutbox(ctx, first[0]); err != nil {
			t.Fatal(err)
		}
		second, err := q.ClaimOutbox(ctx, tid, time.Minute, 20)
		if err != nil || len(second) != 1 {
			t.Fatalf("second claim %+v %v", second, err)
		}
		if !second[0].NextAttemptAt.After(first[0].NextAttemptAt) {
			t.Fatalf("the second claim has the lease end of the first claim: %v", second[0].NextAttemptAt)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, `UPDATE outbox SET next_attempt_at = now() - interval '1 second' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	claimed, err := s.Q().ClaimOutbox(ctx, tid, time.Minute, 20)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim %+v %v", claimed, err)
	}
	// A different statement holds the lock of the entry for 1.5 s.
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `SELECT 1 FROM outbox WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tid, id); err != nil {
		t.Fatal(err)
	}
	type startResult struct {
		e   *store.OutboxEntry
		err error
	}
	done := make(chan startResult, 1)
	go func() {
		e, err := s.Q().StartOutboxDelivery(ctx, claimed[0], 2*time.Hour)
		done <- startResult{e, err}
	}()
	time.Sleep(1500 * time.Millisecond)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	var left time.Duration
	if err := s.Pool().QueryRow(ctx, `SELECT EXTRACT(EPOCH FROM ($1::timestamptz - clock_timestamp())) * 1000000`,
		r.e.NextAttemptAt).Scan(&left); err != nil {
		t.Fatal(err)
	}
	left *= time.Microsecond
	if left < 2*time.Hour-time.Second {
		t.Fatalf("the lease after the wait is %s, want 2h", left)
	}
}

// outboxAnalyzer is a DBTX that runs each statement with EXPLAIN ANALYZE in a
// savepoint before it runs the statement. It counts the rows that each statement
// reads from the table outbox.
type outboxAnalyzer struct {
	t    testing.TB
	tx   pgx.Tx
	read map[string]float64
}

func (a *outboxAnalyzer) analyze(ctx context.Context, sql string, args []any) {
	a.t.Helper()
	if _, err := a.tx.Exec(ctx, `SAVEPOINT outbox_explain`); err != nil {
		a.t.Fatal(err)
	}
	var out []map[string]any
	if err := a.tx.QueryRow(ctx, `EXPLAIN (ANALYZE, FORMAT JSON) `+sql, args...).Scan(&out); err != nil {
		a.t.Fatalf("explain %q: %v", sql, err)
	}
	if _, err := a.tx.Exec(ctx, `ROLLBACK TO SAVEPOINT outbox_explain`); err != nil {
		a.t.Fatal(err)
	}
	plan, _ := out[0]["Plan"].(map[string]any)
	var rows float64
	var walk func(n map[string]any)
	walk = func(n map[string]any) {
		if n["Relation Name"] == "outbox" && n["Node Type"] != "ModifyTable" {
			loops, _ := n["Actual Loops"].(float64)
			for _, k := range []string{"Actual Rows", "Rows Removed by Filter", "Rows Removed by Index Recheck"} {
				v, _ := n[k].(float64)
				rows += v * loops
			}
		}
		children, _ := n["Plans"].([]any)
		for _, c := range children {
			if child, ok := c.(map[string]any); ok {
				walk(child)
			}
		}
	}
	walk(plan)
	a.read[strings.Join(strings.Fields(sql), " ")] += rows
}

func (a *outboxAnalyzer) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	a.analyze(ctx, sql, args)
	return a.tx.Exec(ctx, sql, args...)
}

func (a *outboxAnalyzer) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	a.analyze(ctx, sql, args)
	return a.tx.Query(ctx, sql, args...)
}

func (a *outboxAnalyzer) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	a.analyze(ctx, sql, args)
	return a.tx.QueryRow(ctx, sql, args...)
}

// total returns the rows that all statements read from the table outbox, and
// starts a new count.
func (a *outboxAnalyzer) total() float64 {
	var n float64
	for _, v := range a.read {
		n += v
	}
	a.read = map[string]float64{}
	return n
}

// TestOutboxHeldEmailsAreNotRead makes sure that the polls of the worker do not read
// the emails that it keeps in the outbox. HoldOutboxEmails moves them out of the due
// range. Then the list of the tenants with due entries and the claim do not read
// them. A tenant whose kept emails are its only pending entries is not in the list.
func TestOutboxHeldEmailsAreNotRead(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	q := s.Q()
	const tid = "ten_held"
	const kept = 1500
	boxTenant(t, s, tid)
	if _, err := s.Pool().Exec(ctx, `INSERT INTO outbox (tenant_id, id, kind, payload)
		SELECT $1, 'obx_held_' || lpad(g::text, 5, '0'), 'email', '{"to": "ada@example.com"}' FROM generate_series(1, $2::int) g`,
		tid, kept); err != nil {
		t.Fatal(err)
	}
	sms := outboxEntry(t, s, tid, store.OutboxSMS)
	makeDue(t, s, tid)
	// Two holds move all kept emails. The third hold finds no due email.
	var held []int64
	for range 3 {
		n, err := q.HoldOutboxEmails(ctx, tid, 10*time.Minute, 1000)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, n)
	}
	if held[0] != 1000 || held[1] != kept-1000 || held[2] != 0 {
		t.Fatalf("the holds moved %v emails, want [1000 %d 0]", held, kept-1000)
	}
	if _, err := s.Pool().Exec(ctx, `ANALYZE outbox`); err != nil {
		t.Fatal(err)
	}

	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	a := &outboxAnalyzer{t: t, tx: tx, read: map[string]float64{}}
	aq := store.NewQ(a)
	const most = 50
	tenants, err := aq.TenantsWithPendingOutbox(ctx)
	if err != nil || len(tenants) != 1 || tenants[0] != tid {
		t.Fatalf("tenants %v %v", tenants, err)
	}
	if n := a.total(); n > most {
		t.Errorf("the list of the tenants read %.0f outbox rows", n)
	}
	claimed, err := aq.ClaimOutbox(ctx, tid, time.Minute, 20, store.OutboxEmail)
	if err != nil || len(claimed) != 1 || claimed[0].ID != sms {
		t.Fatalf("claim %+v %v", claimed, err)
	}
	if n := a.total(); n > most {
		t.Errorf("the claim read %.0f outbox rows", n)
	}
	if n, err := aq.HoldOutboxEmails(ctx, tid, 10*time.Minute, 1000); err != nil || n != 0 {
		t.Fatalf("hold %d %v", n, err)
	}
	if n := a.total(); n > most {
		t.Errorf("the hold read %.0f outbox rows", n)
	}
	// After the claim, the kept emails are the only pending entries of the tenant.
	if tenants, err := aq.TenantsWithPendingOutbox(ctx); err != nil || len(tenants) != 0 {
		t.Fatalf("tenants with only kept emails %v %v", tenants, err)
	}
}
