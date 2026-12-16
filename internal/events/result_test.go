package events_test

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/module"
)

// moduleError is the error text of the test module sms.test_error.
var moduleError atomic.Value

type errorSMS struct{}

func (errorSMS) Send(context.Context, sms.Message) error {
	text, _ := moduleError.Load().(string)
	return errors.New(text)
}

func init() {
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{ID: "sms.test_error", CoreAPI: module.CoreAPIv1_1,
		New: func(module.Context) (sms.Sender, error) { return errorSMS{}, nil }})
}

// setModuleError sets the error text of the module sms.test_error until the end of
// the test.
func setModuleError(t *testing.T, text string) {
	t.Helper()
	moduleError.Store(text)
	t.Cleanup(func() { moduleError.Store("") })
}

// TestErrorTextIsStored makes sure that the worker stores a valid error text for a
// failed attempt. The text is valid UTF-8 without NUL bytes, with 500 bytes or less.
// The worker cuts it only between two whole characters. Then the attempt counts.
func TestErrorTextIsStored(t *testing.T) {
	for _, tc := range []struct{ name, text, want string }{
		{"character at the limit", strings.Repeat("a", 499) + "é and more text", strings.Repeat("a", 499)},
		{"NUL byte", "the gateway\x00 refused the message", "the gateway refused the message"},
		{"bytes that are not UTF-8", "the gateway \xff\xfe refused the message", "the gateway  refused the message"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := storetest.New(t)
			ctx := context.Background()
			mk := storetest.MasterKey(t)
			km := keys.NewManager(s, mk)
			tn := newTenant(t, s, km, "error-text", store.TenantSettings{
				Modules: map[string]string{module.SlotSMSProvider: "sms.test_error"},
			})
			setModuleError(t, tc.text)
			sendSMS(t, s, tn.ID, events.SMS{To: "+442079460060", Text: "Your OathID code is 121212.", Code: "121212", Kind: "code"})
			setDue(t, s, tn.ID, store.OutboxSMS, time.Second)
			w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk})
			if n, err := w.RunOnce(ctx); err != nil || n != 1 {
				t.Fatalf("n=%d err=%v", n, err)
			}
			e, _ := smsEntry(t, s, tn.ID)
			if e.Attempts != 1 || e.LastError == nil || *e.LastError != tc.want {
				t.Fatalf("entry %+v, error text %q", e, deref(e.LastError))
			}
		})
	}
}

func deref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

// refuseUpdates makes the database refuse each update of an outbox entry for which
// cond is true. cond is an SQL condition on OLD and NEW.
func refuseUpdates(t *testing.T, s *store.Store, cond string) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.Pool().Exec(ctx, `CREATE FUNCTION test_refuse_update() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF `+cond+` THEN RAISE EXCEPTION 'the test refuses the update'; END IF; RETURN NEW; END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, `CREATE TRIGGER test_refuse_update BEFORE UPDATE ON outbox
		FOR EACH ROW EXECUTE FUNCTION test_refuse_update()`); err != nil {
		t.Fatal(err)
	}
}

// TestErrorTextNotAccepted makes sure that a failed attempt counts also if the store
// refuses its error text. Then the worker stores a standard error text.
func TestErrorTextNotAccepted(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := newTenant(t, s, km, "refused-text", store.TenantSettings{
		Modules: map[string]string{module.SlotSMSProvider: "sms.test_error"},
	})
	setModuleError(t, "the gateway refused the message")
	refuseUpdates(t, s, `NEW.last_error = 'the gateway refused the message'`)
	sendSMS(t, s, tn.ID, events.SMS{To: "+442079460061", Text: "Your OathID code is 131313.", Code: "131313", Kind: "code"})
	setDue(t, s, tn.ID, store.OutboxSMS, time.Second)
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk})
	if n, err := w.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	e, _ := smsEntry(t, s, tn.ID)
	if e.Attempts != 1 || deref(e.LastError) != events.ErrorTextNotRecorded {
		t.Fatalf("entry %+v, error text %q", e, deref(e.LastError))
	}
}

// TestResultWriteErrorContinues makes sure that the worker continues with the next
// entry and the next tenant. The store does not record the result of a delivery.
// The entry without a result is due again when its lease ends.
func TestResultWriteErrorContinues(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	first := newTenant(t, s, km, "result-a", store.TenantSettings{
		Modules: map[string]string{module.SlotSMSProvider: "sms.test_error"},
	})
	second := newTenant(t, s, km, "result-b", store.TenantSettings{
		Modules: map[string]string{module.SlotSMSProvider: "sms.test_gateway"},
	})
	setModuleError(t, "the gateway refused the message")
	sendSMS(t, s, first.ID, events.SMS{To: "+442079460062", Text: "Your OathID code is 141414.", Code: "141414", Kind: "code"})
	setDue(t, s, first.ID, store.OutboxSMS, 2*time.Second)
	sendSMS(t, s, first.ID, events.SMS{To: "+442079460063", Text: "Your OathID code is 151515.", Code: "151515", Kind: "code"})
	if _, err := s.Pool().Exec(ctx, `UPDATE outbox SET next_attempt_at = now() - interval '1 second'
		WHERE tenant_id = $1 AND payload->>'to' = '+442079460063'`, first.ID); err != nil {
		t.Fatal(err)
	}
	sendSMS(t, s, second.ID, events.SMS{To: "+442079460064", Text: "Your OathID code is 161616.", Code: "161616", Kind: "code"})
	setDue(t, s, second.ID, store.OutboxSMS, time.Second)
	var refused string
	if err := s.Pool().QueryRow(ctx, `SELECT id FROM outbox WHERE payload->>'to' = '+442079460062'`).Scan(&refused); err != nil {
		t.Fatal(err)
	}
	// The store refuses each result of the first entry.
	refuseUpdates(t, s, `NEW.id = '`+refused+`' AND NEW.attempts <> OLD.attempts`)
	before := len(smsGateway.messages())

	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk})
	if n, err := w.RunOnce(ctx); err != nil || n != 3 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	entries, err := s.Q().ListOutbox(ctx, first.ID, store.OutboxSMS, 10)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries %+v %v", entries, err)
	}
	for _, e := range entries {
		if want := 1; e.ID == refused {
			want = 0
			if e.Attempts != want {
				t.Fatalf("entry without a result %+v", e)
			}
		} else if e.Attempts != want {
			t.Fatalf("next entry %+v", e)
		}
	}
	if got := smsGateway.messages(); len(got) != before+1 || got[len(got)-1].To != "+442079460064" {
		t.Fatalf("the next tenant got %+v", got[before:])
	}
}

// TestLeaseCoversTheDelivery makes sure that the lease of an entry is longer than
// the delivery timeout and the result write together, also during a delivery.
func TestLeaseCoversTheDelivery(t *testing.T) {
	for _, d := range []time.Duration{events.DefaultDeliveryTimeout, time.Minute, time.Second, 10 * time.Millisecond} {
		w := events.NewWorker(events.WorkerConfig{DeliveryTimeout: d})
		if lease := events.LeaseOf(w); lease <= d+events.ResultTimeout {
			t.Errorf("delivery timeout %s: lease %s", d, lease)
		}
	}
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := newTenant(t, s, km, "lease-time", store.TenantSettings{
		Modules: map[string]string{module.SlotSMSProvider: "sms.test_gate"},
	})
	sendSMS(t, s, tn.ID, events.SMS{To: "+442079460065", Text: "Your OathID code is 171717.", Code: "171717", Kind: "code"})
	setDue(t, s, tn.ID, store.OutboxSMS, time.Second)
	g := newGate(t)
	const d = time.Second
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, DeliveryTimeout: d})
	worker := runWorker(ctx, w)
	g.waitStarted(t)
	var left float64
	err := s.Pool().QueryRow(ctx, `SELECT EXTRACT(EPOCH FROM (next_attempt_at - clock_timestamp())) FROM outbox
		WHERE tenant_id = $1`, tn.ID).Scan(&left)
	close(g.release)
	waitWorker(t, worker)
	if err != nil {
		t.Fatal(err)
	}
	if got := time.Duration(left * float64(time.Second)); got <= d+events.ResultTimeout {
		t.Fatalf("the lease during the delivery ends after %s", got)
	}
}

// TestKeptEmailsLeaveTheDueRange makes sure that the worker without SMTP and without
// the console moves the kept emails out of the due range. Then the next polls do not
// read them, and the tenant is not in the list of the tenants with due entries.
func TestKeptEmailsLeaveTheDueRange(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := newTenant(t, s, km, "kept", store.TenantSettings{})
	for _, code := range []string{"181818", "191919"} {
		sendEmail(t, s, tn.ID, events.Email{To: "ada@example.com", Subject: "Your OathID code", Text: "Your code is " + code + ".", Code: code})
	}
	setDue(t, s, tn.ID, store.OutboxEmail, time.Second)
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk})
	if n, err := w.RunOnce(ctx); err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	var waiting int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND attempts = 0
		AND delivered_at IS NULL AND next_attempt_at > now() + $2::bigint * interval '1 microsecond'`,
		tn.ID, (events.KeptEmailWait - time.Minute).Microseconds()).Scan(&waiting); err != nil {
		t.Fatal(err)
	}
	if waiting != 2 {
		t.Fatalf("%d kept emails left the due range, want 2", waiting)
	}
	if tenants, err := s.Q().TenantsWithPendingOutbox(ctx); err != nil || len(tenants) != 0 {
		t.Fatalf("tenants %v %v", tenants, err)
	}
}

// TestKeptEmailsOverTheHoldLimit makes sure that the claim does not get a kept email
// that the poll did not move out of the due range. One poll moves a maximum of
// events.HoldLimit kept emails.
func TestKeptEmailsOverTheHoldLimit(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := newTenant(t, s, km, "kept-limit", store.TenantSettings{})
	if _, err := s.Pool().Exec(ctx, `INSERT INTO outbox (tenant_id, id, kind, payload, next_attempt_at)
		SELECT $1, 'obx_kept_' || lpad(g::text, 5, '0'), 'email', '{"to": "ada@example.com"}', now() - interval '1 second'
		FROM generate_series(1, $2::int) g`, tn.ID, events.HoldLimit+1); err != nil {
		t.Fatal(err)
	}
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk})
	if n, err := w.RunOnce(ctx); err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	var attempted, due int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE attempts > 0 OR last_error IS NOT NULL),
		count(*) FILTER (WHERE next_attempt_at <= now()) FROM outbox WHERE tenant_id = $1`, tn.ID).Scan(&attempted, &due); err != nil {
		t.Fatal(err)
	}
	if attempted != 0 || due != 1 {
		t.Fatalf("%d kept emails have an attempt, %d are due; want 0 and 1", attempted, due)
	}
}

// TestWebhookErrorHasNoURL makes sure that the error text of a failed webhook does
// not contain the URL of the endpoint. This applies to the outbox and the log.
func TestWebhookErrorHasNoURL(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := newTenant(t, s, km, "hook-url", store.TenantSettings{})
	// A port without a server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	const secretPath = "hooks/t0ken-in-the-path"
	whID := id.New(id.Webhook)
	err = s.Tx(ctx, func(q *store.Q) error {
		if err := q.CreateWebhook(ctx, &store.Webhook{
			TenantID: tn.ID, ID: whID, URL: "http://" + addr + "/" + secretPath, EventTypes: []string{events.RiskDecision},
			Enabled: true, SecretEnc: mk.Seal([]byte(hooks.NewSecret()), tn.ID+":"+whID),
		}); err != nil {
			return err
		}
		return events.Emit(ctx, q, tn.ID, events.RiskDecision, "", map[string]any{"action": "block"})
	})
	if err != nil {
		t.Fatal(err)
	}
	logs := captureLogs(t)
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, Outbound: loopbackPolicy})
	if n, err := w.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	entries, err := s.Q().ListOutbox(ctx, tn.ID, store.OutboxWebhook, 10)
	if err != nil || len(entries) != 1 || entries[0].LastError == nil {
		t.Fatalf("entries %+v %v", entries, err)
	}
	for _, text := range []string{*entries[0].LastError, logs.String()} {
		if strings.Contains(text, secretPath) || strings.Contains(text, "http://") {
			t.Fatalf("the error text has the URL: %q", text)
		}
	}
}
