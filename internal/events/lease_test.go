package events_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/module"
)

// TestDeliveryAfterTheLeaseEnds makes sure that the entry of a worker that stopped
// after its claim is due again when the lease ends. While the lease holds, a
// different worker does not deliver the entry. The claim of the stopped worker
// cannot record a result.
func TestDeliveryAfterTheLeaseEnds(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := newTenant(t, s, km, "lease", store.TenantSettings{})
	sendEmail(t, s, tn.ID, events.Email{To: "ada@example.com", Subject: "Your OathID code", Text: "Your code is 777777.", Code: "777777"})
	setDue(t, s, tn.ID, store.OutboxEmail, time.Second)

	// A worker claims the entry and stops before the delivery.
	const lease = time.Second
	claimedAt := time.Now()
	claimed, err := s.Q().ClaimOutbox(ctx, tn.ID, lease, 20)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim %+v %v", claimed, err)
	}
	var out bytes.Buffer
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, Console: true, Out: &out})
	if n, err := w.RunOnce(ctx); err != nil || n != 0 || out.Len() != 0 {
		t.Fatalf("run during the lease: n=%d err=%v output %q", n, err, out.String())
	}
	time.Sleep(time.Until(claimedAt.Add(lease + 150*time.Millisecond)))
	if n, err := w.RunOnce(ctx); err != nil || n != 1 || !strings.Contains(out.String(), "code: 777777") {
		t.Fatalf("run after the lease: n=%d err=%v output %q", n, err, out.String())
	}
	entries, err := s.Q().ListOutbox(ctx, tn.ID, store.OutboxEmail, 10)
	if err != nil || len(entries) != 1 || entries[0].DeliveredAt == nil || entries[0].Attempts != 1 {
		t.Fatalf("entries %+v %v", entries, err)
	}
	if err := s.Q().MarkOutboxRetry(ctx, claimed[0], "late", time.Second, false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("result of the stopped worker: %v", err)
	}
}

// TestDeliveryTimeout makes sure that the worker stops a delivery after the delivery
// timeout, and records a failed attempt.
func TestDeliveryTimeout(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := newTenant(t, s, km, "timeout", store.TenantSettings{
		Modules: map[string]string{module.SlotSMSProvider: "sms.test_gate"},
	})
	sendSMS(t, s, tn.ID, events.SMS{To: "+442079460040", Text: "Your OathID code is 888888.", Code: "888888", Kind: "code"})
	setDue(t, s, tn.ID, store.OutboxSMS, time.Second)
	newGate(t)
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, DeliveryTimeout: 200 * time.Millisecond})
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if n, err := w.RunOnce(tctx); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	e, _ := smsEntry(t, s, tn.ID)
	if e.Attempts != 1 || e.DeliveredAt != nil || e.FailedAt != nil || e.LastError == nil ||
		!strings.Contains(*e.LastError, context.DeadlineExceeded.Error()) {
		t.Fatalf("entry %+v", e)
	}
}

// TestStopDuringADelivery makes sure that a stop of the worker during a delivery does
// not record a failed attempt. The worker ends the claims of the entries that it did
// not deliver, thus the next run delivers them immediately. If the module finishes
// the delivery after the stop, the worker records the delivery. Then the entry does
// not get a second delivery.
func TestStopDuringADelivery(t *testing.T) {
	for _, finish := range []bool{false, true} {
		name := "the module stops"
		if finish {
			name = "the module finishes"
		}
		t.Run(name, func(t *testing.T) {
			s := storetest.New(t)
			ctx := context.Background()
			mk := storetest.MasterKey(t)
			km := keys.NewManager(s, mk)
			tn := newTenant(t, s, km, "stop", store.TenantSettings{
				Modules: map[string]string{module.SlotSMSProvider: "sms.test_gate"},
			})
			sendSMS(t, s, tn.ID, events.SMS{To: "+442079460050", Text: "Your OathID code is 999999.", Code: "999999", Kind: "code"})
			setDue(t, s, tn.ID, store.OutboxSMS, 2*time.Second)
			sendSMS(t, s, tn.ID, events.SMS{To: "+442079460051", Text: "Your OathID code is 101010.", Code: "101010", Kind: "code"})
			if _, err := s.Pool().Exec(ctx, `UPDATE outbox SET next_attempt_at = now() - interval '1 second'
				WHERE tenant_id = $1 AND payload->>'to' = '+442079460051'`, tn.ID); err != nil {
				t.Fatal(err)
			}
			g := newGate(t)
			g.ignoreCtx = finish
			w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk})
			wctx, stop := context.WithCancel(ctx)
			worker := runWorker(wctx, w)
			if to := g.waitStarted(t); to != "+442079460050" {
				t.Fatalf("the first delivery is to %s", to)
			}
			stop()
			if finish {
				close(g.release)
			}
			r := waitWorker(t, worker)
			if !finish {
				close(g.release)
			}
			if !errors.Is(r.err, context.Canceled) || r.n != 1 {
				t.Fatalf("worker: n=%d err=%v", r.n, r.err)
			}
			entries, err := s.Q().ListOutbox(ctx, tn.ID, store.OutboxSMS, 10)
			if err != nil || len(entries) != 2 {
				t.Fatalf("entries %+v %v", entries, err)
			}
			// The list has the newest entry first.
			first, second := entries[1], entries[0]
			if second.DeliveredAt != nil || second.Attempts != 0 || second.LastError != nil {
				t.Fatalf("second entry after the stop %+v", second)
			}
			if finish && (first.DeliveredAt == nil || first.Attempts != 1) ||
				!finish && (first.DeliveredAt != nil || first.Attempts != 0 || first.LastError != nil) {
				t.Fatalf("first entry after the stop %+v", first)
			}
			// The next run delivers each entry without a delivery: immediately, and
			// one time.
			want := 2
			if finish {
				want = 1
			}
			if n, err := w.RunOnce(ctx); err != nil || n != want {
				t.Fatalf("next run: n=%d err=%v", n, err)
			}
			sent, _ := g.result()
			if len(sent) != 2 || sent[0].To == sent[1].To {
				t.Fatalf("the module sent %+v", sent)
			}
		})
	}
}
