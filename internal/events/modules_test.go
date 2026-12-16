package events_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/oathid/oathid/ext/email"
	"github.com/oathid/oathid/internal/connectors/smtptest"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
	"github.com/oathid/oathid/module"
)

// recorder is a test module of email.Sender/v1. It keeps each message.
type recorder struct {
	mu   sync.Mutex
	msgs []email.Message
}

func (r *recorder) Send(ctx context.Context, m email.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, m)
	return nil
}

func (r *recorder) messages() []email.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]email.Message(nil), r.msgs...)
}

// reset removes the kept messages. Thus a test that runs more than one time (-count)
// sees only its own messages.
func (r *recorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = nil
}

var senderA, senderB = &recorder{}, &recorder{}

func init() {
	module.Register(module.EmailSenderV1, module.Info[email.Sender]{ID: "email.test_a", CoreAPI: module.CoreAPIv1_1,
		New:          func(module.Context) (email.Sender, error) { return senderA, nil },
		ConfigSchema: json.RawMessage(`{"type": "object", "properties": {"region": {"type": "string"}}}`)})
	module.Register(module.EmailSenderV1, module.Info[email.Sender]{ID: "email.test_b", CoreAPI: module.CoreAPIv1_1,
		New: func(module.Context) (email.Sender, error) { return senderB, nil }})
}

func newTenant(t *testing.T, s *store.Store, km *keys.Manager, slug string, settings store.TenantSettings) *store.Tenant {
	t.Helper()
	ctx := context.Background()
	tn := &store.Tenant{Slug: slug, Name: slug, Issuer: "http://localhost:9999/t/" + slug, UIURL: "http://localhost:9999", Settings: settings}
	if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, tn) }); err != nil {
		t.Fatal(err)
	}
	return tn
}

func sendEmail(t *testing.T, s *store.Store, tenantID string, m events.Email) {
	t.Helper()
	ctx := context.Background()
	if err := s.Tx(ctx, func(q *store.Q) error { return events.SendEmail(ctx, q, tenantID, m) }); err != nil {
		t.Fatal(err)
	}
}

// Two tenants with different email modules operate in one process: the worker sends
// the email of each tenant through the module of that tenant, with the
// configuration of that tenant. A third tenant uses the built-in module email.smtp.
func TestTwoTenantsWithDifferentEmailModules(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	srv := smtptest.New(t)

	ta := newTenant(t, s, km, "tenant-a", store.TenantSettings{
		Modules:      map[string]string{module.SlotEmailSender: "email.test_a"},
		ModuleConfig: map[string]json.RawMessage{module.SlotEmailSender: json.RawMessage(`{"region": "eu"}`)},
	})
	tb := newTenant(t, s, km, "tenant-b", store.TenantSettings{Modules: map[string]string{module.SlotEmailSender: "email.test_b"}})
	tc := newTenant(t, s, km, "tenant-c", store.TenantSettings{})
	sendEmail(t, s, ta.ID, events.Email{From: "A <a@example.com>", To: "ada@example.com", Subject: "Code A", Text: "Your code is 111111.", HTML: "<p>111111</p>", Code: "111111", Kind: "code"})
	sendEmail(t, s, tb.ID, events.Email{To: "bob@example.com", Subject: "Code B", Text: "Your code is 222222.", Code: "222222", Kind: "recovery_code"})
	sendEmail(t, s, tc.ID, events.Email{To: "cy@example.com", Subject: "Code C", Text: "Your code is 333333.", Code: "333333", Kind: "code"})

	senderA.reset()
	senderB.reset()
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, SMTPURL: srv.URL()})
	if n, err := w.RunOnce(ctx); err != nil || n != 3 {
		t.Fatalf("n=%d err=%v", n, err)
	}

	a, b := senderA.messages(), senderB.messages()
	wantA := email.Message{TenantID: ta.ID, Config: json.RawMessage(`{"region": "eu"}`), From: "A <a@example.com>", To: "ada@example.com",
		Subject: "Code A", Text: "Your code is 111111.", HTML: "<p>111111</p>", Kind: "code"}
	if len(a) != 1 || !sameMessage(a[0], wantA) {
		t.Fatalf("module A got %+v", a)
	}
	wantB := email.Message{TenantID: tb.ID, To: "bob@example.com", Subject: "Code B", Text: "Your code is 222222.", Kind: "recovery_code"}
	if len(b) != 1 || !sameMessage(b[0], wantB) {
		t.Fatalf("module B got %+v", b)
	}
	if msgs := srv.Messages(); len(msgs) != 1 || len(msgs[0].To) != 1 || msgs[0].To[0] != "cy@example.com" {
		t.Fatalf("email.smtp sent %+v", msgs)
	}
	for _, tid := range []string{ta.ID, tb.ID, tc.ID} {
		entries, _ := s.Q().ListOutbox(ctx, tid, store.OutboxEmail, 10)
		if len(entries) != 1 || entries[0].DeliveredAt == nil {
			t.Fatalf("tenant %s: entries %+v", tid, entries)
		}
	}
}

func sameMessage(got, want email.Message) bool {
	if (len(got.Config) == 0) != (len(want.Config) == 0) {
		return false
	}
	if len(want.Config) > 0 {
		var g, w any
		if json.Unmarshal(got.Config, &g) != nil || json.Unmarshal(want.Config, &w) != nil || !jsonEqual(g, w) {
			return false
		}
	}
	got.Config, want.Config = nil, nil
	return got.TenantID == want.TenantID && got.From == want.From && got.To == want.To && got.Subject == want.Subject &&
		got.Text == want.Text && got.HTML == want.HTML && got.Kind == want.Kind
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// Without SMTP and without the console, the emails of a tenant with email.smtp stay
// in the outbox. A tenant with a different module gets its emails.
func TestNoSMTPKeepsOnlyTheEmailsOfEmailSMTP(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tb := newTenant(t, s, km, "tenant-b", store.TenantSettings{Modules: map[string]string{module.SlotEmailSender: "email.test_b"}})
	tc := newTenant(t, s, km, "tenant-c", store.TenantSettings{})
	before := len(senderB.messages())
	sendEmail(t, s, tb.ID, events.Email{To: "bob@example.com", Subject: "s", Text: "t"})
	sendEmail(t, s, tc.ID, events.Email{To: "cy@example.com", Subject: "s", Text: "t"})

	var out bytes.Buffer
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, Out: &out})
	if n, err := w.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if got := senderB.messages(); len(got) != before+1 || got[len(got)-1].TenantID != tb.ID {
		t.Fatalf("module B got %+v", got)
	}
	if out.Len() != 0 {
		t.Fatalf("the worker printed %q", out.String())
	}
	entries, _ := s.Q().ListOutbox(ctx, tc.ID, store.OutboxEmail, 1)
	if len(entries) != 1 || entries[0].DeliveredAt != nil || entries[0].Attempts != 0 {
		t.Fatalf("entries %+v", entries)
	}
}

// If the SMTP server refuses the email with a reply that contains the address, the
// log and the stored error of the entry do not contain the address. A tenant with a
// module that is not in the binary gets a failed attempt, and the worker continues.
func TestDeliveryErrorsHaveNoAddress(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	srv := smtptest.New(t)
	srv.RejectRecipients("550 5.1.1 <ada@example.com>: Recipient address rejected")
	tc := newTenant(t, s, km, "tenant-c", store.TenantSettings{})
	tg := newTenant(t, s, km, "tenant-g", store.TenantSettings{Modules: map[string]string{module.SlotEmailSender: "email.gone"}})
	sendEmail(t, s, tc.ID, events.Email{To: "ada@example.com", Subject: "s", Text: "Your code is 444444.", Code: "444444"})
	sendEmail(t, s, tg.ID, events.Email{To: "gus@example.com", Subject: "s", Text: "Your code is 555555.", Code: "555555"})

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, SMTPURL: srv.URL()})
	if n, err := w.RunOnce(ctx); err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	var stored []string
	for _, tid := range []string{tc.ID, tg.ID} {
		entries, _ := s.Q().ListOutbox(ctx, tid, store.OutboxEmail, 1)
		if len(entries) != 1 || entries[0].Attempts != 1 || entries[0].DeliveredAt != nil || entries[0].LastError == nil {
			t.Fatalf("tenant %s: entries %+v", tid, entries)
		}
		stored = append(stored, *entries[0].LastError)
	}
	if !strings.Contains(stored[0], "550") || !strings.Contains(stored[1], "email.gone") {
		t.Fatalf("stored errors %q", stored)
	}
	all := logs.String() + strings.Join(stored, "\n")
	if !strings.Contains(logs.String(), "outbox delivery failed") {
		t.Fatalf("logs %s", logs.String())
	}
	for _, pii := range []string{"ada@example.com", "gus@example.com", "444444", "555555", "Your code"} {
		if strings.Contains(all, pii) {
			t.Fatalf("the logs or the stored errors contain %q:\n%s", pii, all)
		}
	}
}

// Module settings that the worker cannot read stop only the emails of that tenant.
// The worker continues with the entries of the other tenants.
func TestBadModuleSettingsStopOnlyThatTenant(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	bad := newTenant(t, s, km, "tenant-bad", store.TenantSettings{})
	good := newTenant(t, s, km, "tenant-good", store.TenantSettings{Modules: map[string]string{module.SlotEmailSender: "email.test_b"}})
	if _, err := s.Pool().Exec(ctx, `UPDATE tenants SET settings = jsonb_set(settings, '{modules}', '{"email.sender": 5}') WHERE id = $1`, bad.ID); err != nil {
		t.Fatal(err)
	}
	before := len(senderB.messages())
	sendEmail(t, s, bad.ID, events.Email{To: "ada@example.com", Subject: "s", Text: "t"})
	sendEmail(t, s, good.ID, events.Email{To: "bob@example.com", Subject: "s", Text: "t"})

	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, Console: true, Out: &bytes.Buffer{}})
	if n, err := w.RunOnce(ctx); err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if got := senderB.messages(); len(got) != before+1 || got[len(got)-1].TenantID != good.ID {
		t.Fatalf("module B got %+v", got)
	}
	entries, _ := s.Q().ListOutbox(ctx, bad.ID, store.OutboxEmail, 1)
	if len(entries) != 1 || entries[0].Attempts != 1 || entries[0].DeliveredAt != nil || entries[0].LastError == nil ||
		!strings.Contains(*entries[0].LastError, "module settings") {
		t.Fatalf("entries %+v", entries)
	}
}
