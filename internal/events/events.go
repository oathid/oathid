// Package events writes events and messages to the outbox in the same transaction
// as the change. The worker delivers them: webhooks with Standard Webhooks
// signatures, emails through the email module of the tenant, and text messages
// through the SMS module of the tenant.
package events

import (
	"context"
	"encoding/json"
	"time"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// The event types of release 0.1.
const (
	IdentityCreated   = "oathid.identity.created"
	IdentityUpdated   = "oathid.identity.updated"
	IdentityDeleted   = "oathid.identity.deleted"
	CredentialAdded   = "oathid.credential.added"
	CredentialRemoved = "oathid.credential.removed"
	SessionCreated    = "oathid.session.created"
	SessionRevoked    = "oathid.session.revoked"
	FlowCompleted     = "oathid.flow.completed"
	FlowFailed        = "oathid.flow.failed"
	RiskDecision      = "oathid.risk.decision"
	WebhookTest       = "oathid.webhook.test"
)

// Types is the list of the event types that a webhook can select.
var Types = []string{
	IdentityCreated, IdentityUpdated, IdentityDeleted, CredentialAdded, CredentialRemoved,
	SessionCreated, SessionRevoked, FlowCompleted, FlowFailed, RiskDecision,
}

// CloudEvent is a CloudEvents 1.0 event in the JSON format.
type CloudEvent struct {
	SpecVersion     string          `json:"specversion"`
	ID              string          `json:"id"`
	Source          string          `json:"source"`
	Type            string          `json:"type"`
	Time            time.Time       `json:"time"`
	Subject         string          `json:"subject,omitempty"`
	DataContentType string          `json:"datacontenttype"`
	TraceParent     string          `json:"traceparent,omitempty"`
	Data            json.RawMessage `json:"data"`
}

// NewEvent makes a CloudEvent.
func NewEvent(ctx context.Context, tenantID, typ, subject string, data any) (*CloudEvent, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	ev := &CloudEvent{
		SpecVersion:     "1.0",
		ID:              id.New(id.Event),
		Source:          "oathid://tenants/" + tenantID,
		Type:            typ,
		Time:            time.Now().UTC().Truncate(time.Millisecond),
		Subject:         subject,
		DataContentType: "application/json",
		Data:            b,
	}
	if tid := httpx.TraceID(ctx); tid != "" {
		ev.TraceParent = "00-" + tid + "-0000000000000001-01"
	}
	return ev, nil
}

// webhookPayload is the payload of an outbox entry of the kind "webhook".
type webhookPayload struct {
	Event *CloudEvent `json:"event"`
}

// Emit writes the event to the outbox, one entry for each enabled webhook that
// selects the event type. Call it in the transaction of the change.
func Emit(ctx context.Context, q *store.Q, tenantID, typ, subject string, data any) error {
	hooks, err := q.WebhooksForEvent(ctx, tenantID, typ)
	if err != nil || len(hooks) == 0 {
		return err
	}
	ev, err := NewEvent(ctx, tenantID, typ, subject, data)
	if err != nil {
		return err
	}
	for _, h := range hooks {
		if err := enqueueWebhook(ctx, q, tenantID, h.ID, ev); err != nil {
			return err
		}
	}
	return nil
}

// EmitTo writes the event to the outbox for one webhook only.
func EmitTo(ctx context.Context, q *store.Q, tenantID, webhookID, typ, subject string, data any) (*CloudEvent, error) {
	ev, err := NewEvent(ctx, tenantID, typ, subject, data)
	if err != nil {
		return nil, err
	}
	return ev, enqueueWebhook(ctx, q, tenantID, webhookID, ev)
}

func enqueueWebhook(ctx context.Context, q *store.Q, tenantID, webhookID string, ev *CloudEvent) error {
	payload, err := json.Marshal(webhookPayload{Event: ev})
	if err != nil {
		return err
	}
	wid := webhookID
	return q.InsertOutbox(ctx, &store.OutboxEntry{
		TenantID: tenantID, ID: id.New(id.Outbox), Kind: store.OutboxWebhook, WebhookID: &wid, Payload: payload,
	})
}

// SendDecoy writes an outbox entry of the kind decoy in place of an email that the
// flow must not send. The entry has the state delivered from the insert, thus no
// worker sends it, also a worker of an earlier release. The statement is the insert
// of SendEmail, thus the flow does the same database operations with and without an
// email (the sign-in form uniform, issue #41). The row is smaller and has fewer index
// entries than an email row. The code-send wait limits the requests for each
// identifier, thus an attacker gets few samples of that small difference. The entry
// holds no personal data, and the cleanup of the outbox removes it. Call it in
// a transaction.
func SendDecoy(ctx context.Context, q *store.Q, tenantID string, at time.Time) error {
	payload, err := json.Marshal(Email{})
	if err != nil {
		return err
	}
	return q.InsertOutbox(ctx, &store.OutboxEntry{
		TenantID: tenantID, ID: id.New(id.Outbox), Kind: store.OutboxDecoy, Payload: payload, DeliveredAt: &at,
	})
}

// Email is the payload of an outbox entry of the kind "email".
type Email struct {
	From    string `json:"from"`
	To      string `json:"to"`
	Subject string `json:"subject"`
	Text    string `json:"text"`
	// HTML is the body as HTML, or an empty string.
	HTML string `json:"html,omitempty"`
	// Code is the one-time code in the email. The console sender shows it in dev.
	Code string `json:"code,omitempty"`
	// Kind is the kind of message of the template, for example "code".
	Kind string `json:"kind,omitempty"`
	// IdentityID is the identity that the email is for, if it is known. The worker
	// does not use it. The erasure of an identity finds its emails with it.
	IdentityID string `json:"identity_id,omitempty"`
}

// SMS is the payload of an outbox entry of the kind "sms". The worker sends it
// through the SMS module of the tenant (the slot sms.provider). After the delivery
// and after the last failed attempt, the worker removes the members with personal
// data (store.OutboxSMSPersonal).
type SMS struct {
	// To is the phone number in the E.164 format.
	To string `json:"to"`
	// Text is the text of the message.
	Text string `json:"text"`
	// Code is the one-time code in the text. The console module shows it in dev.
	Code string `json:"code,omitempty"`
	// Kind is the kind of message of the template, for example "code".
	Kind string `json:"kind,omitempty"`
	// IdentityID is the identity that the message is for, if it is known. The
	// erasure of an identity finds its pending messages with it.
	IdentityID string `json:"identity_id,omitempty"`
}

// SendSMS writes a text message to the outbox. Call it in the transaction of the
// change.
func SendSMS(ctx context.Context, q *store.Q, tenantID string, m SMS) error {
	payload, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return q.InsertOutbox(ctx, &store.OutboxEntry{
		TenantID: tenantID, ID: id.New(id.Outbox), Kind: store.OutboxSMS, Payload: payload,
	})
}

// SendEmail writes an email to the outbox. Call it in the transaction of the change.
func SendEmail(ctx context.Context, q *store.Q, tenantID string, m Email) error {
	payload, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return q.InsertOutbox(ctx, &store.OutboxEntry{
		TenantID: tenantID, ID: id.New(id.Outbox), Kind: store.OutboxEmail, Payload: payload,
	})
}
