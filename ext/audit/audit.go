// Package audit has the interface audit.Sink/v1 of the catalog. An audit sink sends
// the audit events of OathID to a different system, for example a SIEM.
//
// The package module registers the modules: module.AuditSinkV1 is this interface.
package audit

import (
	"context"
	"encoding/json"
	"time"
)

// Event is one audit event. It has the members of an audit event of the Admin API,
// without the IP address.
type Event struct {
	// ID is the ID of the event. It is unique.
	ID string
	// TenantID is the ID of the tenant of the event.
	TenantID string
	// Time is the time of the event.
	Time time.Time
	// Action is the action, for example "identity.created".
	Action string
	// ActorType is the type of the actor: "api_key", "identity", "client",
	// "system" or "anonymous".
	ActorType string
	// ActorID is the ID of the actor, or an empty string.
	ActorID string
	// TargetType is the type of the target, for example "identity".
	TargetType string
	// TargetID is the ID of the target, or an empty string.
	TargetID string
	// CauseCodes are the cause codes of a risk decision.
	CauseCodes []string
	// Details is a JSON object with the data of the action. It does not contain
	// traits.
	Details json.RawMessage
	// TraceID is the W3C trace ID of the request, or an empty string.
	TraceID string
}

// Sink sends audit events to a different system. The core calls the methods from
// more than one goroutine at the same time.
type Sink interface {
	// Send sends the events, in their sequence. If Send returns an error, the core
	// can send the same events again. Thus the receiver can get an event two
	// times: the event ID finds the copies.
	Send(ctx context.Context, events []Event) error
}
