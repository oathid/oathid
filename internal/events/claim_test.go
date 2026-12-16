package events_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/modaccess"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/module"
)

// gate controls the test module sms.test_gate. Send of the module tells the test
// that it started. Then it waits until the test releases it or the context ends.
// Then it reads the tenant secret of the member api_token, if the configuration has
// one, and keeps the message.
type gate struct {
	started chan string
	release chan struct{}
	// ignoreCtx makes Send wait for the release also when the context ends. Set it
	// before the worker starts.
	ignoreCtx bool

	mu      sync.Mutex
	sent    []sms.Message
	secrets int
}

var currentGate atomic.Pointer[gate]

// newGate sets a new gate for the module sms.test_gate until the end of the test.
func newGate(t *testing.T) *gate {
	t.Helper()
	g := &gate{started: make(chan string, 10), release: make(chan struct{})}
	currentGate.Store(g)
	t.Cleanup(func() { currentGate.Store(nil) })
	return g
}

// waitStarted waits until a delivery of the module sms.test_gate starts, and returns
// its phone number.
func (g *gate) waitStarted(t *testing.T) string {
	t.Helper()
	select {
	case to := <-g.started:
		return to
	case <-time.After(10 * time.Second):
		t.Fatal("the delivery did not start")
		return ""
	}
}

func (g *gate) result() (sent []sms.Message, secrets int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]sms.Message(nil), g.sent...), g.secrets
}

type gateSMS struct{ c module.Context }

func (s gateSMS) Send(ctx context.Context, m sms.Message) error {
	g := currentGate.Load()
	if g == nil {
		return errors.New("the test has no gate")
	}
	g.started <- m.To
	if g.ignoreCtx {
		<-g.release
	} else {
		select {
		case <-g.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var cfg struct {
		APIToken string `json:"api_token"`
	}
	if len(m.Config) > 0 {
		if err := json.Unmarshal(m.Config, &cfg); err != nil {
			return err
		}
	}
	if cfg.APIToken != "" {
		if _, err := s.c.Secret(ctx, m.TenantID, cfg.APIToken); err != nil {
			return err
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sent = append(g.sent, m)
	if cfg.APIToken != "" {
		g.secrets++
	}
	return nil
}

func init() {
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{ID: "sms.test_gate", CoreAPI: module.CoreAPIv1_2,
		New: func(c module.Context) (sms.Sender, error) { return gateSMS{c: c}, nil },
		ConfigSchema: json.RawMessage(`{"type": "object", "properties": {
			"api_token": {"type": "string", "x-oathid-secret": true}}}`)})
}

// newIdentity makes an identity in the default schema of the tenant.
func newIdentity(t *testing.T, s *store.Store, tenantID string) string {
	t.Helper()
	idn := id.New(id.Identity)
	err := s.Q().CreateIdentity(context.Background(), &store.Identity{TenantID: tenantID, ID: idn, SchemaID: store.DefaultSchemaID,
		State: "active", Traits: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	return idn
}

// erase deletes the identity as the Admin API does, and returns the time of the
// deletion.
func erase(ctx context.Context, s *store.Store, tenantID, identityID string) (time.Duration, error) {
	start := time.Now()
	err := s.Tx(ctx, func(q *store.Q) error { return identity.Delete(ctx, q, tenantID, identityID) })
	return time.Since(start), err
}

// setDue sets the due time of the pending entries of the tenant and the kind to the
// time of the database minus ago. Thus the entries are due, and their order is
// known.
func setDue(t *testing.T, s *store.Store, tenantID, kind string, ago time.Duration) {
	t.Helper()
	if _, err := s.Pool().Exec(context.Background(), `UPDATE outbox SET next_attempt_at = now() - $3::interval
		WHERE tenant_id = $1 AND kind = $2 AND delivered_at IS NULL AND failed_at IS NULL`,
		tenantID, kind, strconv.FormatInt(ago.Microseconds(), 10)+" microseconds"); err != nil {
		t.Fatal(err)
	}
}

// smallPool opens a second store on the database of s, with a pool of n
// connections.
func smallPool(t *testing.T, s *store.Store, n int) *store.Store {
	t.Helper()
	u, err := url.Parse(s.Pool().Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	v := u.Query()
	v.Set("pool_max_conns", strconv.Itoa(n))
	u.RawQuery = v.Encode()
	small, err := store.Open(context.Background(), u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(small.Close)
	return small
}

// waitsForLock tells if a statement on the database of s waits for a lock.
func waitsForLock(t *testing.T, s *store.Store) bool {
	t.Helper()
	var n int
	if err := s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

type runResult struct {
	n   int
	err error
}

// runWorker starts RunOnce of the worker, and returns the channel of its result.
func runWorker(ctx context.Context, w *events.Worker) <-chan runResult {
	ch := make(chan runResult, 1)
	go func() {
		n, err := w.RunOnce(ctx)
		ch <- runResult{n, err}
	}()
	return ch
}

// waitWorker waits for the result of runWorker.
func waitWorker(t *testing.T, ch <-chan runResult) runResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(30 * time.Second):
		t.Fatal("the worker did not finish")
		return runResult{}
	}
}

// TestDeliveryWithASmallPool makes sure that the worker and an erasure finish with a
// pool of 2 connections. The worker delivers an SMS to the identity. During the
// delivery, the erasure of the identity starts, and then the SMS module reads a
// tenant secret through the pool.
func TestDeliveryWithASmallPool(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := newTenant(t, s, km, "pool", store.TenantSettings{
		Modules:      map[string]string{module.SlotSMSProvider: "sms.test_gate"},
		ModuleConfig: map[string]json.RawMessage{module.SlotSMSProvider: json.RawMessage(`{"api_token": "gw_token"}`)},
	})
	if _, _, err := s.Q().PutTenantSecret(ctx, tn.ID, "gw_token", modaccess.SealSecret(mk, tn.ID, "gw_token", "test-only-token")); err != nil {
		t.Fatal(err)
	}
	idn := newIdentity(t, s, tn.ID)
	sendSMS(t, s, tn.ID, events.SMS{To: "+442079460020", Text: "Your OathID code is 333333.", Code: "333333", Kind: "code", IdentityID: idn})
	setDue(t, s, tn.ID, store.OutboxSMS, time.Second)

	small := smallPool(t, s, 2)
	g := newGate(t)
	w := events.NewWorker(events.WorkerConfig{Store: small, MasterKey: mk, ModuleCore: modaccess.New(small, mk)})
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	worker := runWorker(tctx, w)
	g.waitStarted(t)

	erased := make(chan error, 1)
	go func() {
		_, err := erase(tctx, small, tn.ID, idn)
		erased <- err
	}()
	// Wait until the erasure ends or waits for a lock.
	var eraseErr error
	eraseDone := false
wait:
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		select {
		case eraseErr = <-erased:
			eraseDone = true
			break wait
		default:
		}
		if waitsForLock(t, s) {
			break wait
		}
	}
	close(g.release)

	r := waitWorker(t, worker)
	if !eraseDone {
		select {
		case eraseErr = <-erased:
		case <-time.After(30 * time.Second):
			t.Fatal("the erasure did not finish")
		}
	}
	if r.err != nil || r.n != 1 {
		t.Fatalf("worker: n=%d err=%v", r.n, r.err)
	}
	if eraseErr != nil {
		t.Fatalf("erasure: %v", eraseErr)
	}
	if sent, secrets := g.result(); len(sent) != 1 || secrets != 1 {
		t.Fatalf("the module sent %d messages and read %d secrets", len(sent), secrets)
	}
	if entries, err := s.Q().ListOutbox(ctx, tn.ID, store.OutboxSMS, 10); err != nil || len(entries) != 0 {
		t.Fatalf("SMS entries after the erasure: %+v %v", entries, err)
	}
}

// TestErasureDoesNotWaitForADelivery makes sure that an erasure does not wait while
// the worker delivers a webhook. The claim of the worker also has an email to the
// identity, after the webhook. After the erasure, the worker does not send the email.
func TestErasureDoesNotWaitForADelivery(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := newTenant(t, s, km, "slow-hook", store.TenantSettings{})

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()

	idn := newIdentity(t, s, tn.ID)
	whID := id.New(id.Webhook)
	err := s.Tx(ctx, func(q *store.Q) error {
		if err := q.CreateWebhook(ctx, &store.Webhook{
			TenantID: tn.ID, ID: whID, URL: srv.URL, EventTypes: []string{events.IdentityCreated}, Enabled: true,
			SecretEnc: mk.Seal([]byte(hooks.NewSecret()), tn.ID+":"+whID),
		}); err != nil {
			return err
		}
		if err := events.Emit(ctx, q, tn.ID, events.IdentityCreated, idn, map[string]any{"identity_id": idn}); err != nil {
			return err
		}
		return events.SendEmail(ctx, q, tn.ID, events.Email{To: "ada@example.com", Subject: "Your OathID code",
			Text: "Your code is 444444.", Code: "444444", IdentityID: idn})
	})
	if err != nil {
		t.Fatal(err)
	}
	// The worker delivers the webhook first.
	setDue(t, s, tn.ID, store.OutboxWebhook, 2*time.Second)
	setDue(t, s, tn.ID, store.OutboxEmail, time.Second)

	var out bytes.Buffer
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, Console: true, Out: &out, Outbound: loopbackPolicy})
	worker := runWorker(ctx, w)
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the webhook delivery did not start")
	}
	ectx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	took, err := erase(ectx, s, tn.ID, idn)
	if err != nil || took > 2*time.Second {
		t.Fatalf("the erasure waited for the delivery: %v after %s", err, took)
	}
	unblock()

	r := waitWorker(t, worker)
	if r.err != nil || r.n != 1 {
		t.Fatalf("worker: n=%d err=%v", r.n, r.err)
	}
	if strings.Contains(out.String(), "444444") {
		t.Fatalf("the worker sent the email after the erasure: %q", out.String())
	}
	if entries, err := s.Q().ListOutbox(ctx, tn.ID, store.OutboxEmail, 10); err != nil || len(entries) != 0 {
		t.Fatalf("email entries after the erasure: %+v %v", entries, err)
	}
	hooksOut, err := s.Q().ListOutbox(ctx, tn.ID, store.OutboxWebhook, 10)
	if err != nil || len(hooksOut) != 1 || hooksOut[0].DeliveredAt == nil {
		t.Fatalf("webhook entries %+v %v", hooksOut, err)
	}
}

// TestResultWriteAfterAnErasure makes sure that an erasure during the delivery of an
// SMS to the identity does not wait. The delivery finishes, and its result write does
// not add the entry again. Then the worker delivers the next entry of its claim.
func TestResultWriteAfterAnErasure(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := storetest.MasterKey(t)
	km := keys.NewManager(s, mk)
	tn := newTenant(t, s, km, "erased-sms", store.TenantSettings{
		Modules: map[string]string{module.SlotSMSProvider: "sms.test_gate"},
	})
	erased, other := newIdentity(t, s, tn.ID), newIdentity(t, s, tn.ID)
	sendSMS(t, s, tn.ID, events.SMS{To: "+442079460030", Text: "Your OathID code is 555555.", Code: "555555", Kind: "code", IdentityID: erased})
	setDue(t, s, tn.ID, store.OutboxSMS, 2*time.Second)
	sendSMS(t, s, tn.ID, events.SMS{To: "+442079460031", Text: "Your OathID code is 666666.", Code: "666666", Kind: "code", IdentityID: other})
	if _, err := s.Pool().Exec(ctx, `UPDATE outbox SET next_attempt_at = now() - interval '1 second'
		WHERE tenant_id = $1 AND payload->>'identity_id' = $2`, tn.ID, other); err != nil {
		t.Fatal(err)
	}

	g := newGate(t)
	w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk})
	worker := runWorker(ctx, w)
	if to := g.waitStarted(t); to != "+442079460030" {
		t.Fatalf("the first delivery is to %s", to)
	}
	ectx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	took, err := erase(ectx, s, tn.ID, erased)
	if err != nil || took > 2*time.Second {
		close(g.release)
		t.Fatalf("the erasure waited for the delivery: %v after %s", err, took)
	}
	close(g.release)

	r := waitWorker(t, worker)
	if r.err != nil || r.n != 2 {
		t.Fatalf("worker: n=%d err=%v", r.n, r.err)
	}
	if sent, _ := g.result(); len(sent) != 2 {
		t.Fatalf("the module sent %d messages", len(sent))
	}
	entries, err := s.Q().ListOutbox(ctx, tn.ID, store.OutboxSMS, 10)
	if err != nil || len(entries) != 1 || entries[0].DeliveredAt == nil {
		t.Fatalf("SMS entries after the erasure: %+v %v", entries, err)
	}
	var p map[string]any
	if err := json.Unmarshal(entries[0].Payload, &p); err != nil {
		t.Fatal(err)
	}
	expectRedacted(t, p)
	if n, err := w.RunOnce(ctx); err != nil || n != 0 {
		t.Fatalf("second run: n=%d err=%v", n, err)
	}
}
