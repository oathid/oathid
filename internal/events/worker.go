package events

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/telemetry"
)

// WorkerConfig is the configuration of the outbox worker.
type WorkerConfig struct {
	Store     *store.Store
	MasterKey *keys.MasterKey
	// SMTPURL is the SMTP server, for example smtp://mailpit:1025.
	SMTPURL string
	// Console writes emails to stdout instead of SMTP (dev role without SMTP).
	Console bool
	// Interval is the time between two polls. The default is 250 ms.
	Interval time.Duration
	// HTTPClient sends the webhooks. The default has a timeout of 10 s.
	HTTPClient *http.Client
	// Out receives the console emails. The default is stdout.
	Out io.Writer
}

// Worker delivers the outbox entries.
type Worker struct {
	cfg WorkerConfig
}

// MaxAttempts is the number of delivery attempts before an entry fails.
const MaxAttempts = 8

// NewWorker makes a worker.
func NewWorker(cfg WorkerConfig) *Worker {
	if cfg.Interval <= 0 {
		cfg.Interval = 250 * time.Millisecond
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = hooks.OutboundClient(10 * time.Second)
	}
	if cfg.Out == nil {
		cfg.Out = os.Stdout
	}
	return &Worker{cfg: cfg}
}

// Run delivers outbox entries until ctx ends.
func (w *Worker) Run(ctx context.Context) error {
	if w.cfg.SMTPURL == "" && !w.cfg.Console {
		slog.WarnContext(ctx, "OATHID_SMTP_URL is not set: emails stay in the outbox")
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
			for _, e := range entries {
				if w.skip(e) {
					continue
				}
				done++
				if err := w.attempt(ctx, q, e); err != nil {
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

// attempt delivers one entry in an outbox.deliver span and records the result. It
// returns an error only if the store cannot record the result.
func (w *Worker) attempt(ctx context.Context, q *store.Q, e *store.OutboxEntry) error {
	ctx, span := otel.Tracer(tracerName).Start(ctx, "outbox.deliver",
		trace.WithSpanKind(trace.SpanKindConsumer),
		trace.WithAttributes(
			attribute.String("oathid.outbox.kind", e.Kind),
			attribute.String("oathid.tenant_id", e.TenantID),
			attribute.String("oathid.outbox.entry_id", e.ID),
		))
	defer span.End()
	derr := w.deliver(ctx, q, e)
	if derr == nil {
		if err := q.MarkOutboxDelivered(ctx, e.TenantID, e.ID, time.Now().UTC()); err != nil {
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
	return q.MarkOutboxRetry(ctx, e.TenantID, e.ID, truncate(derr.Error(), 500), next, failed)
}

// skip tells if the worker leaves the entry in the outbox: an email without a sender.
func (w *Worker) skip(e *store.OutboxEntry) bool {
	return e.Kind == store.OutboxEmail && w.cfg.SMTPURL == "" && !w.cfg.Console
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

func (w *Worker) deliver(ctx context.Context, q *store.Q, e *store.OutboxEntry) error {
	switch e.Kind {
	case store.OutboxWebhook:
		return w.deliverWebhook(ctx, q, e)
	case store.OutboxEmail:
		var m Email
		if err := json.Unmarshal(e.Payload, &m); err != nil {
			return err
		}
		if w.cfg.SMTPURL != "" {
			return SendSMTP(ctx, w.cfg.SMTPURL, m)
		}
		_, err := fmt.Fprintf(w.cfg.Out, "\n=== oathid dev email ===\nTo: %s\nSubject: %s\n\n%s\n=== code: %s ===\n\n",
			m.To, m.Subject, m.Text, m.Code)
		return err
	default:
		return fmt.Errorf("unknown outbox kind %q", e.Kind)
	}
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

// SendSMTP sends an email through the SMTP server of the URL: smtp://host:port
// (STARTTLS if the server offers it) or smtps://host:port (TLS). A user and a
// password in the URL enable PLAIN authentication.
func SendSMTP(ctx context.Context, rawURL string, m Email) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("OATHID_SMTP_URL is not valid: %w", err)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "25"
		if u.Scheme == "smtps" {
			port = "465"
		}
	}
	addr := net.JoinHostPort(host, port)
	from := m.From
	if from == "" {
		from = "OathID <no-reply@localhost>"
	}
	fromAddr := from
	if i := strings.LastIndex(from, "<"); i >= 0 {
		fromAddr = strings.TrimSuffix(from[i+1:], ">")
	}
	if strings.ContainsAny(m.To+m.Subject+from, "\r\n") {
		return errors.New("the email has a line break in a header")
	}
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		from, m.To, m.Subject, time.Now().UTC().Format(time.RFC1123Z), strings.ReplaceAll(m.Text, "\n", "\r\n"))
	var auth smtp.Auth
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = smtp.PlainAuth("", u.User.Username(), pw, host)
	}
	done := make(chan error, 1)
	go func() {
		if u.Scheme == "smtps" {
			done <- sendTLS(addr, host, auth, fromAddr, m.To, msg.Bytes())
			return
		}
		done <- smtp.SendMail(addr, auth, fromAddr, []string{m.To}, msg.Bytes())
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(15 * time.Second):
		return errors.New("the SMTP server did not answer in 15 s")
	}
}

func sendTLS(addr, host string, auth smtp.Auth, from, to string, msg []byte) error {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	wc, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write(msg); err != nil {
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return c.Quit()
}
