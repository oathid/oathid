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
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
	// DeliveryTimeout is the maximum time of one delivery. The default is
	// DefaultDeliveryTimeout. The lease of an entry is two times this time plus the
	// maximum time of the result write. The claim sets the lease, and the start of
	// the delivery sets it again.
	DeliveryTimeout time.Duration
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
//
// The worker holds no transaction and no lock during a delivery. For each tenant,
// it claims the due entries in one statement (store.ClaimOutbox). The claim gives
// each entry a lease. Then the worker delivers each entry outside a transaction, and
// records the result of each delivery in one statement. Thus an erasure
// (store.EraseIdentity) does not wait for a delivery, and the worker holds no
// connection of the pool during a delivery.
//
// The worker delivers each entry one or more times (at-least-once delivery). If Run
// stops, the worker ends the claims of the entries that it did not deliver: they are
// due immediately. If the process stops before the worker records a result, the
// entry is due again when its lease ends.
//
// Without SMTP and without the console, the worker keeps the emails of a tenant with
// the module email.smtp in the outbox. It moves them out of the due range for
// keptEmailWait, thus the polls do not read them.
type Worker struct {
	cfg        WorkerConfig
	connectors *connectors.Set
}

// MaxAttempts is the number of delivery attempts before an entry fails.
const MaxAttempts = 8

// DefaultDeliveryTimeout is the default maximum time of one delivery
// (WorkerConfig.DeliveryTimeout). The built-in modules stop a delivery after 15 s
// or less.
const DefaultDeliveryTimeout = 30 * time.Second

// claimLimit is the maximum number of entries of one claim.
const claimLimit = 20

// resultTimeout is the maximum time of the statements that record the result of a
// delivery.
const resultTimeout = 5 * time.Second

// releaseTimeout is the maximum time of the statements that end the claims of the
// entries without a result when the worker stops.
const releaseTimeout = 5 * time.Second

// StopTime is the maximum time from the stop of Run until Run returns. It is the time
// of the result write plus the time of the release of the claims. Each module must stop its
// delivery when its context ends.
const StopTime = resultTimeout + releaseTimeout

// maxErrorText is the maximum length in bytes of the error text of a failed attempt.
const maxErrorText = 500

// errorTextNotRecorded is the error text of a failed attempt if the store refuses the
// error text of the delivery. Thus the attempt counts.
const errorTextNotRecorded = "the delivery failed, and the store did not accept its error text"

// keptEmailWait is the time until the worker examines a kept email again. A kept
// email is an email of a tenant with the module email.smtp, without SMTP and without
// the console.
const keptEmailWait = 10 * time.Minute

// holdLimit is the maximum number of kept emails of a tenant that the worker moves
// out of the due range in one poll.
const holdLimit = 1000

// NewWorker makes a worker.
func NewWorker(cfg WorkerConfig) *Worker {
	if cfg.Interval <= 0 {
		cfg.Interval = 250 * time.Millisecond
	}
	if cfg.DeliveryTimeout <= 0 {
		cfg.DeliveryTimeout = DefaultDeliveryTimeout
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
	tenants, err := w.cfg.Store.Q().TenantsWithPendingOutbox(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, tid := range tenants {
		done, err := w.runTenant(ctx, tid)
		n += done
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// lease is the time that a claim, and the start of a delivery, reserve an entry
// for the worker. It is longer than the delivery and the result write together.
func (w *Worker) lease() time.Duration { return 2*w.cfg.DeliveryTimeout + resultTimeout }

// runTenant claims the due entries of a tenant and delivers them. It returns the
// number of attempts. If it stops with an error, it ends the claims of the entries
// that it did not start to deliver.
func (w *Worker) runTenant(ctx context.Context, tenantID string) (int, error) {
	// The module settings of the tenant, read for the first email or SMS.
	var mods *moduleSettings
	var skip []string
	if !w.connectors.Config().EmailReady() {
		// Without SMTP and without the console, the emails of a tenant with the
		// module email.smtp stay in the outbox. The worker moves them out of the due
		// range, and the claim does not get them.
		mods = w.moduleSettings(ctx, tenantID)
		if mods.err == nil && emailModule(mods) == connectors.EmailSMTP {
			if _, err := w.cfg.Store.Q().HoldOutboxEmails(ctx, tenantID, keptEmailWait, holdLimit); err != nil {
				return 0, err
			}
			skip = []string{store.OutboxEmail}
		}
	}
	entries, err := w.cfg.Store.Q().ClaimOutbox(ctx, tenantID, w.lease(), claimLimit, skip...)
	if err != nil {
		return 0, err
	}
	n := 0
	for i, e := range entries {
		if err := ctx.Err(); err != nil {
			w.release(ctx, entries[i:])
			return n, err
		}
		if (e.Kind == store.OutboxEmail || e.Kind == store.OutboxSMS) && mods == nil {
			mods = w.moduleSettings(ctx, tenantID)
		}
		started, unrecorded, err := w.attempt(ctx, e, mods)
		if started {
			n++
		}
		if err != nil {
			rest := entries[i:]
			if started {
				rest = entries[i+1:]
			}
			if unrecorded != nil {
				rest = append([]*store.OutboxEntry{unrecorded}, rest...)
			}
			w.release(ctx, rest)
			return n, err
		}
	}
	return n, nil
}

// release ends the claims of entries without a result. Then the entries are due
// immediately, not at the end of their leases. If the release of an entry is not
// successful, the entry is due when its lease ends.
func (w *Worker) release(ctx context.Context, entries []*store.OutboxEntry) {
	if len(entries) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseTimeout)
	defer cancel()
	for _, e := range entries {
		err := w.cfg.Store.Q().ReleaseOutbox(ctx, e)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			slog.WarnContext(ctx, "release the claim of an outbox entry", "tenant", e.TenantID, "entry", e.ID, "err", err)
			return
		}
	}
}

// moduleSettings reads the module settings of a tenant from the pool, outside a
// transaction.
func (w *Worker) moduleSettings(ctx context.Context, tenantID string) *moduleSettings {
	ms, err := w.cfg.Store.Q().GetTenantModuleSettings(ctx, tenantID)
	if errors.Is(err, store.ErrNotFound) {
		err = nil
	}
	return &moduleSettings{ModuleSettings: ms, err: err}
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

// attempt starts the delivery of one claimed entry, delivers it in an
// outbox.deliver span and records the result. The argument mods has the module
// settings of the tenant of an email or an SMS. An SMS entry that gets no more
// attempts loses its personal data (store.OutboxSMSPersonal).
//
// The delivery does not start if the entry is not in the outbox or the claim of the
// worker is not current. This occurs if an erasure removed the entry, or if a
// different worker claimed it after the end of the lease. The result started tells
// if the delivery started. If the entry is not in the claim of the worker after the
// delivery, the result write changes nothing. If the store does not record the
// result, attempt writes the error to the log, and the entry is due again when its
// lease ends.
//
// The function returns an error only if ctx ends, or if the store cannot start the
// delivery. If ctx ends during the delivery and the delivery has no result, the
// result unrecorded is the entry with its current claim.
func (w *Worker) attempt(ctx context.Context, claimed *store.OutboxEntry, mods *moduleSettings) (started bool, unrecorded *store.OutboxEntry, err error) {
	e, err := w.cfg.Store.Q().StartOutboxDelivery(ctx, claimed, w.lease())
	if errors.Is(err, store.ErrNotFound) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	ctx, span := otel.Tracer(tracerName).Start(ctx, "outbox.deliver",
		trace.WithSpanKind(trace.SpanKindConsumer),
		trace.WithAttributes(
			attribute.String("oathid.outbox.kind", e.Kind),
			attribute.String("oathid.tenant_id", e.TenantID),
			attribute.String("oathid.outbox.entry_id", e.ID),
		))
	defer span.End()
	dctx, cancel := context.WithTimeout(ctx, w.cfg.DeliveryTimeout)
	derr := w.deliver(dctx, e, mods)
	cancel()
	if derr != nil && ctx.Err() != nil {
		// The worker stops. The caller ends the claim: the entry is due immediately,
		// without a failed attempt.
		span.SetStatus(codes.Error, "the worker stopped")
		return true, e, ctx.Err()
	}
	// The result write continues when ctx ends. Thus a stop of the worker after a
	// delivery does not cause a second delivery.
	rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), resultTimeout)
	defer rcancel()
	q := w.cfg.Store.Q()
	if derr == nil {
		err := q.MarkOutboxDelivered(rctx, e, time.Now().UTC(), personal(e)...)
		switch {
		case errors.Is(err, store.ErrNotFound):
			notClaimed(ctx, e)
		case err != nil:
			span.SetStatus(codes.Error, "record the delivery")
			notRecorded(ctx, e, err)
			return true, nil, nil
		}
		telemetry.OutboxDelivered(e.Kind)
		return true, nil, nil
	}
	telemetry.OutboxFailed(e.Kind)
	span.SetStatus(codes.Error, "delivery failed")
	attempts := e.Attempts + 1
	failed := attempts >= MaxAttempts
	text := errorText(derr.Error(), maxErrorText)
	slog.WarnContext(ctx, "outbox delivery failed", "tenant", e.TenantID, "entry", e.ID, "kind", e.Kind, "attempt", attempts, "err", text)
	err = q.MarkOutboxRetry(rctx, e, text, backoff(attempts), failed, personal(e)...)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		// The attempt counts also if the store refuses the error text.
		notRecorded(ctx, e, err)
		err = q.MarkOutboxRetry(rctx, e, errorTextNotRecorded, backoff(attempts), failed, personal(e)...)
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		notClaimed(ctx, e)
	case err != nil:
		notRecorded(ctx, e, err)
	}
	return true, nil, nil
}

// notRecorded logs that the store did not record the result of a delivery.
func notRecorded(ctx context.Context, e *store.OutboxEntry, err error) {
	slog.WarnContext(ctx, "record the result of an outbox delivery", "tenant", e.TenantID, "entry", e.ID, "kind", e.Kind, "err", err)
}

// errorText returns the error text of a failed attempt for the store: valid UTF-8
// without NUL bytes, with n bytes or less. It cuts the text only between two whole
// characters.
func errorText(s string, n int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// notClaimed logs that the result of a delivery is not recorded: an erasure removed
// the entry during the delivery, or a different worker claimed it.
func notClaimed(ctx context.Context, e *store.OutboxEntry) {
	slog.InfoContext(ctx, "the outbox entry is not in the claim of the worker after the delivery: the result is not recorded",
		"tenant", e.TenantID, "entry", e.ID, "kind", e.Kind)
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

func (w *Worker) deliver(ctx context.Context, e *store.OutboxEntry, mods *moduleSettings) error {
	switch e.Kind {
	case store.OutboxWebhook:
		return w.deliverWebhook(ctx, e)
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

func (w *Worker) deliverWebhook(ctx context.Context, e *store.OutboxEntry) error {
	if e.WebhookID == nil {
		return errors.New("the entry has no webhook")
	}
	hook, err := w.cfg.Store.Q().GetWebhook(ctx, e.TenantID, *e.WebhookID)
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
		return withoutURL(err)
	}
	req.Header.Set("Content-Type", "application/cloudevents+json")
	req.Header.Set("User-Agent", "OathID-Webhooks/0.1")
	req.Header.Set("webhook-id", p.Event.ID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("webhook-signature", sig)
	resp, err := w.cfg.HTTPClient.Do(req)
	if err != nil {
		return withoutURL(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the endpoint returned status %d", resp.StatusCode)
	}
	return nil
}

// withoutURL removes the URL of the endpoint from the error of a webhook request. The
// URL can contain a secret of the tenant, and the worker writes the error to the
// outbox and to its log.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("the webhook request failed: %w", ue.Err)
	}
	return err
}
