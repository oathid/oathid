package events_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/module"
)

// smsRecorder is a test module of sms.Sender/v1. It keeps each message. If fail is
// true, each send fails.
type smsRecorder struct {
	mu   sync.Mutex
	msgs []sms.Message
	fail bool
}

func (r *smsRecorder) Send(ctx context.Context, m sms.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return errors.New("the gateway refused the message")
	}
	r.msgs = append(r.msgs, m)
	return nil
}

func (r *smsRecorder) messages() []sms.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]sms.Message(nil), r.msgs...)
}

// reset removes the kept messages. Thus a test that runs more than one time (-count)
// sees only its own messages.
func (r *smsRecorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = nil
}

var smsGateway, smsBroken = &smsRecorder{}, &smsRecorder{fail: true}

func init() {
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{ID: "sms.test_gateway", CoreAPI: module.CoreAPIv1_1,
		New:          func(module.Context) (sms.Sender, error) { return smsGateway, nil },
		ConfigSchema: json.RawMessage(`{"type": "object", "properties": {"sender_id": {"type": "string"}}}`)})
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{ID: "sms.test_broken", CoreAPI: module.CoreAPIv1_1,
		New: func(module.Context) (sms.Sender, error) { return smsBroken, nil }})
}

func sendSMS(t *testing.T, s *store.Store, tenantID string, m events.SMS) {
	t.Helper()
	ctx := context.Background()
	if err := s.Tx(ctx, func(q *store.Q) error { return events.SendSMS(ctx, q, tenantID, m) }); err != nil {
		t.Fatal(err)
	}
}

// smsEntry returns the only SMS entry of the tenant and its payload.
func smsEntry(t *testing.T, s *store.Store, tenantID string) (*store.OutboxEntry, map[string]any) {
	t.Helper()
	entries, err := s.Q().ListOutbox(context.Background(), tenantID, store.OutboxSMS, 10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("SMS entries %+v %v", entries, err)
	}
	var p map[string]any
	if err := json.Unmarshal(entries[0].Payload, &p); err != nil {
		t.Fatal(err)
	}
	return entries[0], p
}

// expectRedacted makes sure that the payload of an SMS entry has no personal data:
// no phone number, no text, no code and no identity.
func expectRedacted(t *testing.T, p map[string]any) {
	t.Helper()
	for _, k := range store.OutboxSMSPersonal {
		if _, found := p[k]; found {
			t.Fatalf("the payload keeps %s: %v", k, p)
		}
	}
	if p["kind"] != "code" {
		t.Fatalf("payload %v", p)
	}
}

// The worker sends the SMS of each tenant through the SMS module of that tenant, with
// the configuration of that tenant. After the delivery, the entry keeps no phone
// number, no text and no code (data minimization).
func TestSMSThroughTheModuleOfTheTenant(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := newTenant(t, s, km, "sms-a", store.TenantSettings{
		Modules:      map[string]string{module.SlotSMSProvider: "sms.test_gateway"},
		ModuleConfig: map[string]json.RawMessage{module.SlotSMSProvider: json.RawMessage(`{"sender_id": "OathID"}`)},
	})
	sendSMS(t, s, tn.ID, events.SMS{To: "+442079460000", Text: "Your OathID code is 123456.", Code: "123456", Kind: "code", IdentityID: "idn_1"})
	smsGateway.reset()
	var out bytes.Buffer
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, Out: &out})
	if n, err := w.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	got := smsGateway.messages()
	if len(got) != 1 || got[0].TenantID != tn.ID || got[0].To != "+442079460000" || got[0].Text != "Your OathID code is 123456." ||
		got[0].Kind != "code" || string(got[0].Config) != `{"sender_id": "OathID"}` {
		t.Fatalf("module got %+v", got)
	}
	e, p := smsEntry(t, s, tn.ID)
	if e.DeliveredAt == nil {
		t.Fatalf("entry %+v", e)
	}
	expectRedacted(t, p)
	if out.Len() != 0 {
		t.Fatalf("the console wrote %q", out.String())
	}
}

// In the dev role, a tenant without an SMS module uses sms.console: the worker writes
// the SMS to the console. Outside the dev role, the SMS of that tenant fails: the
// slot sms.provider has no built-in module. After the last attempt, the entry keeps
// no personal data.
func TestSMSConsoleAndNoModule(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	dev := newTenant(t, s, km, "sms-dev", store.TenantSettings{})
	sendSMS(t, s, dev.ID, events.SMS{To: "+442079460000", Text: "Your OathID code is 654321.", Code: "654321", Kind: "code"})
	var out bytes.Buffer
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, Dev: true, Out: &out})
	if n, err := w.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if want := "\n=== oathid dev SMS ===\nTo: +442079460000\n\nYour OathID code is 654321.\n=== code: 654321 ===\n\n"; out.String() != want {
		t.Fatalf("console %q", out.String())
	}
	_, p := smsEntry(t, s, dev.ID)
	expectRedacted(t, p)

	serve := newTenant(t, s, km, "sms-serve", store.TenantSettings{})
	sendSMS(t, s, serve.ID, events.SMS{To: "+442079460001", Text: "Your OathID code is 111111.", Code: "111111", Kind: "code", IdentityID: "idn_2"})
	out.Reset()
	w = events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, Out: &out})
	if n, err := w.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	e, p := smsEntry(t, s, serve.ID)
	if e.DeliveredAt != nil || e.FailedAt != nil || e.LastError == nil || !strings.Contains(*e.LastError, "sms.provider") {
		t.Fatalf("entry %+v", e)
	}
	// A pending entry keeps its data for the next attempt.
	if p["to"] != "+442079460001" || p["code"] != "111111" {
		t.Fatalf("pending payload %v", p)
	}
	if out.Len() != 0 {
		t.Fatalf("the serve role wrote %q", out.String())
	}
	lastAttempt(t, s, serve.ID)
	if n, err := w.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	e, p = smsEntry(t, s, serve.ID)
	if e.FailedAt == nil {
		t.Fatalf("entry %+v", e)
	}
	expectRedacted(t, p)
}

// An error of the SMS module gives a retry. The error and the log contain no
// phone number and no code.
func TestSMSModuleFailure(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := newTenant(t, s, km, "sms-broken", store.TenantSettings{Modules: map[string]string{module.SlotSMSProvider: "sms.test_broken"}})
	sendSMS(t, s, tn.ID, events.SMS{To: "+442079460000", Text: "Your OathID code is 222222.", Code: "222222", Kind: "code"})
	logs := captureLogs(t)
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk})
	if n, err := w.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	e, _ := smsEntry(t, s, tn.ID)
	if e.Attempts != 1 || e.DeliveredAt != nil || e.FailedAt != nil || e.LastError == nil {
		t.Fatalf("entry %+v", e)
	}
	for _, secret := range []string{"+442079460000", "2079460000", "222222"} {
		if strings.Contains(*e.LastError, secret) || strings.Contains(logs.String(), secret) {
			t.Fatalf("personal data in the error or the log: %q %q", *e.LastError, logs.String())
		}
	}
}

// lastAttempt sets the attempts of the SMS entry of the tenant to one less than the
// maximum, and makes the entry due.
func lastAttempt(t *testing.T, s *store.Store, tenantID string) {
	t.Helper()
	if _, err := s.Pool().Exec(context.Background(), `UPDATE outbox SET attempts = $2, next_attempt_at = now() - interval '1 second'
		WHERE tenant_id = $1 AND kind = 'sms'`, tenantID, events.MaxAttempts-1); err != nil {
		t.Fatal(err)
	}
}

// captureLogs sends the logs of the test to a buffer. The test must not run in
// parallel.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &logs
}
