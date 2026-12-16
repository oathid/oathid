package events_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

func TestWebhookDeliveryAndConsoleEmail(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := &store.Tenant{Slug: "acme", Name: "Acme", Issuer: "http://localhost:9999/t/acme", UIURL: "http://localhost:9999"}
	if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, tn) }); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var got []map[string]any
	secret := hooks.NewSecret()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts, _ := strconv.ParseInt(r.Header.Get("webhook-timestamp"), 10, 64)
		want, _ := hooks.Sign(secret, r.Header.Get("webhook-id"), ts, body)
		if r.Header.Get("webhook-signature") != want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var ev map[string]any
		_ = json.Unmarshal(body, &ev)
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	whID := id.New(id.Webhook)
	err := s.Tx(ctx, func(q *store.Q) error {
		if err := q.CreateWebhook(ctx, &store.Webhook{
			TenantID: tn.ID, ID: whID, URL: srv.URL, EventTypes: []string{events.IdentityCreated}, Enabled: true,
			SecretEnc: mk.Seal([]byte(secret), tn.ID+":"+whID),
		}); err != nil {
			return err
		}
		if err := events.Emit(ctx, q, tn.ID, events.IdentityCreated, "idn_1", map[string]any{"identity_id": "idn_1"}); err != nil {
			return err
		}
		// No webhook selects this type: no entry.
		if err := events.Emit(ctx, q, tn.ID, events.SessionCreated, "idn_1", map[string]any{}); err != nil {
			return err
		}
		return events.SendEmail(ctx, q, tn.ID, events.Email{To: "ada@example.com", Subject: "Your OathID code", Text: "Your code is 123456.", Code: "123456"})
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	// The webhook server listens on the loopback address.
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, Console: true, Out: &out, Outbound: loopbackPolicy})
	n, err := w.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("attempts = %d, want 2", n)
	}
	if len(got) != 1 || got[0]["type"] != events.IdentityCreated || got[0]["specversion"] != "1.0" {
		t.Fatalf("webhook events = %v", got)
	}
	if !strings.Contains(out.String(), "code: 123456") {
		t.Fatalf("console output = %q", out.String())
	}
	// Nothing is due after the delivery.
	if n, _ := w.RunOnce(ctx); n != 0 {
		t.Fatalf("second run attempts = %d", n)
	}
}

func TestWebhookRetry(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := &store.Tenant{Slug: "acme", Name: "Acme", Issuer: "http://localhost:9999/t/acme", UIURL: "http://localhost:9999"}
	if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, tn) }); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	whID := id.New(id.Webhook)
	err := s.Tx(ctx, func(q *store.Q) error {
		if err := q.CreateWebhook(ctx, &store.Webhook{
			TenantID: tn.ID, ID: whID, URL: srv.URL, EventTypes: []string{events.RiskDecision}, Enabled: true,
			SecretEnc: mk.Seal([]byte(hooks.NewSecret()), tn.ID+":"+whID),
		}); err != nil {
			return err
		}
		return events.Emit(ctx, q, tn.ID, events.RiskDecision, "", map[string]any{"action": "block"})
	})
	if err != nil {
		t.Fatal(err)
	}
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk})
	if n, err := w.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	entries, err := s.Q().ListOutbox(ctx, tn.ID, store.OutboxWebhook, 10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%v err=%v", entries, err)
	}
	if e := entries[0]; e.Attempts != 1 || e.DeliveredAt != nil || e.LastError == nil {
		t.Fatalf("entry %+v", e)
	}
	// The next attempt is in the future: nothing is due.
	if n, _ := w.RunOnce(ctx); n != 0 {
		t.Fatalf("second run attempts = %d", n)
	}
}

// TestNoConsoleKeepsEmails makes sure that a worker without SMTP and without the
// console (the serve roles) never prints an email or its code: the email stays in
// the outbox.
func TestNoConsoleKeepsEmails(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := &store.Tenant{Slug: "acme", Name: "Acme", Issuer: "http://localhost:9999/t/acme", UIURL: "http://localhost:9999"}
	if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, tn) }); err != nil {
		t.Fatal(err)
	}
	err := s.Tx(ctx, func(q *store.Q) error {
		return events.SendEmail(ctx, q, tn.ID, events.Email{To: "ada@example.com", Subject: "Your OathID code", Text: "Your code is 654321.", Code: "654321"})
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, Out: &out})
	if n, err := w.RunOnce(ctx); err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if out.Len() != 0 {
		t.Fatalf("the worker printed %q", out.String())
	}
	entries, _ := s.Q().ListOutbox(ctx, tn.ID, store.OutboxEmail, 1)
	if len(entries) != 1 || entries[0].DeliveredAt != nil || entries[0].Attempts != 0 {
		t.Fatalf("entries %+v", entries)
	}
}
