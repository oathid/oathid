package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/oathid/oathid/ext/email"
	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/telemetry"
	"github.com/oathid/oathid/module"
)

// WorkerConfig is the configuration of the outbox worker.
type WorkerConfig struct {
	Store     *store.Store
	MasterKey *keys.MasterKey
	// SMTPURL is the SMTP server of the email module email.smtp, for example
	// smtp://mailpit:1025.
	SMTPURL string
	// Console makes email.smtp write emails to stdout, not to SMTP (dev role
	// without SMTP).
	Console bool
	// Dev is the dev role. Only the dev role can make the module sms.console.
	Dev bool
	// Interval is the time between two polls. The default is 250 ms.
	Interval time.Duration
	// HTTPClient sends the webhooks. The default is the outbound client of the
	// hooks (hooks.OutboundClient) with Outbound, with a timeout of 10 s.
	HTTPClient *http.Client
	// Outbound is the outbound rule of the webhooks (package outbound). Nil: the
	// rule without permitted networks.
	Outbound *outbound.Policy
	// Out receives the console emails. The default is stdout.
	Out io.Writer
	// ModuleCore gives each connector module the accesses that it declared.
	ModuleCore module.Core
}

// Worker delivers the outbox entries. It delivers each email through the email
// module of the tenant of the entry (the slot email.sender), and each SMS through
// the SMS module of the tenant (the slot sms.provider).
type Worker struct {
	cfg        WorkerConfig
	connectors *connectors.Set
}

// MaxAttempts is the number of delivery attempts before an entry fails.
const MaxAttempts = 8

// NewWorker makes a worker.
func NewWorker(cfg WorkerConfig) *Worker {
	if cfg.Interval <= 0 {
		cfg.Interval = 250 * time.Millisecond
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = hooks.OutboundClient(cfg.Outbound, 10*time.Second)
	}
	return &Worker{cfg: cfg, connectors: connectors.NewSet(connectors.Config{
		SMTPURL: cfg.SMTPURL, ConsoleEmail: cfg.Console, Dev: cfg.Dev, Out: cfg.Out, Core: cfg.ModuleCore,
	})}
}

// Connectors returns the instances of the connector modules of the worker.
func (w *Worker) Connectors() *connectors.Set { return w.connectors }

// Run delivers outbox entries until ctx ends.
func (w *Worker) Run(ctx context.Context) error {
	if !w.connectors.Config().EmailReady() {
		slog.WarnContext(ctx, "OATHID_SMTP_URL is not set: the emails of the tenants with the email module "+connectors.EmailSMTP+" stay in the outbox")
	}
	t := time.NewTicker(w.cfg.Interval)
	defer t.Stop()
	for {
		if _, err := w.RunOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
			slog.WarnContext(ctx, "outbox worker", "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// RunOnce delivers the entries that are due and returns the number of attempts.
func (w *Worker) RunOnce(ctx context.Context) (int, error) {
	now := time.Now().UTC()
	tenants, err := w.cfg.Store.Q().TenantsWithPendingOutbox(ctx, now)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, tid := range tenants {
		done := 0
		err := w.cfg.Store.Tx(ctx, func(q *store.Q) error {
			entries, err := q.ClaimOutbox(ctx, tid, now, 20)
			if err != nil {
				return err
			}
			// The module settings of the tenant, read for the first email or SMS.
			var mods *moduleSettings
			for _, e := range entries {
				if (e.Kind == store.OutboxEmail || e.Kind == store.OutboxSMS) && mods == nil {
					ms, err := q.GetTenantModuleSettings(ctx, tid)
					if errors.Is(err, store.ErrNotFound) {
						err = nil
					}
					mods = &moduleSettings{ModuleSettings: ms, err: err}
				}
				if w.skip(e, mods) {
					continue
				}
				done++
				if err := w.attempt(ctx, q, e, mods); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return n, err
		}
		n += done
	}
	return n, nil
}

const tracerName = "github.com/oathid/oathid/internal/events"

// moduleSettings are the module settings of the tenant of an email or an SMS, or the
// error of their read. An error stops only the emails and the SMS entries of that
// tenant: they get a failed attempt, and the worker continues with the other
// entries and tenants.
type moduleSettings struct {
	store.ModuleSettings
	err error
}

// attempt delivers one entry in an outbox.deliver span and records the result. It
// returns an error only if the store cannot record the result. mods are the module
// settings of the tenant of an email or an SMS. An SMS entry that gets no more
// attempts loses its personal data (store.OutboxSMSPersonal).
func (w *Worker) attempt(ctx context.Context, q *store.Q, e *store.OutboxEntry, mods *moduleSettings) error {
	ctx, span := otel.Tracer(tracerName).Start(ctx, "outbox.deliver",
		trace.WithSpanKind(trace.SpanKindConsumer),
		trace.WithAttributes(
			attribute.String("oathid.outbox.kind", e.Kind),
			attribute.String("oathid.tenant_id", e.TenantID),
			attribute.String("oathid.outbox.entry_id", e.ID),
		))
	defer span.End()
	derr := w.deliver(ctx, q, e, mods)
	if derr == nil {
		if err := q.MarkOutboxDelivered(ctx, e.TenantID, e.ID, time.Now().UTC(), personal(e)...); err != nil {
			span.SetStatus(codes.Error, "record the delivery")
			return err
		}
		telemetry.OutboxDelivered(e.Kind)
		return nil
	}
	telemetry.OutboxFailed(e.Kind)
	span.SetStatus(codes.Error, "delivery failed")
	attempts := e.Attempts + 1
	failed := attempts >= MaxAttempts
	next := time.Now().UTC().Add(backoff(attempts))
	slog.WarnContext(ctx, "outbox delivery failed", "tenant", e.TenantID, "entry", e.ID, "kind", e.Kind, "attempt", attempts, "err", derr)
	return q.MarkOutboxRetry(ctx, e.TenantID, e.ID, truncate(derr.Error(), 500), next, failed, personal(e)...)
}

// personal returns the members of the payload that the worker removes when the entry
// gets no more attempts: for an SMS, the phone number, the text, the code and the
// identity. The outbox keeps the entry for 7 days without them (data minimization).
// Thus the erasure of an identity removes only the pending SMS entries.
func personal(e *store.OutboxEntry) []string {
	if e.Kind != store.OutboxSMS {
		return nil
	}
	return store.OutboxSMSPersonal
}

// emailModule returns the module ID of the slot email.sender of a tenant.
func emailModule(mods *moduleSettings) string {
	var m map[string]string
	if mods != nil {
		m = mods.Modules
	}
	return module.Selected(m, module.SlotEmailSender)
}

// skip tells if the worker keeps the entry in the outbox: an email of a tenant with
// the module email.smtp, without SMTP and without the console.
func (w *Worker) skip(e *store.OutboxEntry, mods *moduleSettings) bool {
	return e.Kind == store.OutboxEmail && (mods == nil || mods.err == nil) &&
		emailModule(mods) == connectors.EmailSMTP && !w.connectors.Config().EmailReady()
}

func backoff(attempt int) time.Duration {
	d := 5 * time.Second
	for i := 1; i < attempt; i++ {
		d *= 3
	}
	if d > time.Hour {
		d = time.Hour
	}
	return d
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (w *Worker) deliver(ctx context.Context, q *store.Q, e *store.OutboxEntry, mods *moduleSettings) error {
	switch e.Kind {
	case store.OutboxWebhook:
		return w.deliverWebhook(ctx, q, e)
	case store.OutboxEmail:
		return w.deliverEmail(ctx, e, mods)
	case store.OutboxSMS:
		return w.deliverSMS(ctx, e, mods)
	default:
		return fmt.Errorf("unknown outbox kind %q", e.Kind)
	}
}

// deliverEmail sends the email through the email module of the tenant.
func (w *Worker) deliverEmail(ctx context.Context, e *store.OutboxEntry, mods *moduleSettings) error {
	if mods != nil && mods.err != nil {
		return fmt.Errorf("read the module settings of the tenant: %w", mods.err)
	}
	var m Email
	if err := json.Unmarshal(e.Payload, &m); err != nil {
		return err
	}
	id := emailModule(mods)
	trace.SpanFromContext(ctx).SetAttributes(attribute.String("oathid.module", id))
	sender, err := w.connectors.Email(id)
	if err != nil {
		return err
	}
	var cfg json.RawMessage
	if mods != nil {
		cfg = mods.Config[module.SlotEmailSender]
	}
	return sender.Send(connectors.WithCode(ctx, m.Code), email.Message{
		TenantID: e.TenantID, Config: cfg, From: m.From, To: m.To, Subject: m.Subject, Text: m.Text, HTML: m.HTML, Kind: m.Kind,
	})
}

// errNoSMSModule tells that the tenant of an SMS has no module for the slot
// sms.provider.
var errNoSMSModule = errors.New("the tenant has no module for the slot " + module.SlotSMSProvider)

// deliverSMS sends the SMS through the SMS module of the tenant. The slot
// sms.provider has no built-in module: only in the dev role, a tenant without a
// module uses sms.console. The error of a module contains no personal data
// (sms.Sender), thus the worker can log it.
func (w *Worker) deliverSMS(ctx context.Context, e *store.OutboxEntry, mods *moduleSettings) error {
	if mods != nil && mods.err != nil {
		return fmt.Errorf("read the module settings of the tenant: %w", mods.err)
	}
	var m SMS
	if err := json.Unmarshal(e.Payload, &m); err != nil {
		return err
	}
	var selected map[string]string
	var cfg json.RawMessage
	if mods != nil {
		selected, cfg = mods.Modules, mods.Config[module.SlotSMSProvider]
	}
	id := connectors.SMSProvider(selected, w.connectors.Config().Dev)
	if id == "" {
		return errNoSMSModule
	}
	trace.SpanFromContext(ctx).SetAttributes(attribute.String("oathid.module", id))
	sender, err := w.connectors.SMS(id)
	if err != nil {
		return err
	}
	return sender.Send(connectors.WithCode(ctx, m.Code), sms.Message{
		TenantID: e.TenantID, Config: cfg, To: m.To, Text: m.Text, Kind: m.Kind,
	})
}

func (w *Worker) deliverWebhook(ctx context.Context, q *store.Q, e *store.OutboxEntry) error {
	if e.WebhookID == nil {
		return errors.New("the entry has no webhook")
	}
	hook, err := q.GetWebhook(ctx, e.TenantID, *e.WebhookID)
	if errors.Is(err, store.ErrNotFound) {
		// The webhook was deleted: there is nothing to deliver.
		return nil
	}
	if err != nil {
		return err
	}
	var p webhookPayload
	if err := json.Unmarshal(e.Payload, &p); err != nil || p.Event == nil {
		return fmt.Errorf("the payload is not valid: %v", err)
	}
	body, err := json.Marshal(p.Event)
	if err != nil {
		return err
	}
	secret, err := w.cfg.MasterKey.Open(hook.SecretEnc, e.TenantID+":"+hook.ID)
	if err != nil {
		return fmt.Errorf("decrypt the webhook secret: %w", err)
	}
	ts := time.Now().Unix()
	sig, err := hooks.Sign(string(secret), p.Event.ID, ts, body)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hook.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/cloudevents+json")
	req.Header.Set("User-Agent", "OathID-Webhooks/0.1")
	req.Header.Set("webhook-id", p.Event.ID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("webhook-signature", sig)
	resp, err := w.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the endpoint returned status %d", resp.StatusCode)
	}
	return nil
}
