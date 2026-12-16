// Package audit writes an audit event in the same transaction as each change.
package audit

import (
	"context"
	"encoding/json"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// The actor types.
const (
	ActorAPIKey    = "api_key"
	ActorIdentity  = "identity"
	ActorClient    = "client"
	ActorSystem    = "system"
	ActorAnonymous = "anonymous"
)

// Actor is the person or the system that did an action.
type Actor struct {
	Type string
	ID   string
	IP   string
}

type ctxKey struct{}

// WithActor returns a context with the actor.
func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, ctxKey{}, a)
}

// HasActor tells if the context has an actor.
func HasActor(ctx context.Context) bool {
	_, ok := ctx.Value(ctxKey{}).(Actor)
	return ok
}

// ActorFrom returns the actor of the context, or the anonymous actor.
func ActorFrom(ctx context.Context) Actor {
	if a, ok := ctx.Value(ctxKey{}).(Actor); ok {
		return a
	}
	return Actor{Type: ActorAnonymous}
}

// Entry is the data of one audit event. Details must not hold traits.
type Entry struct {
	Action     string
	TargetType string
	TargetID   string
	CauseCodes []string
	Details    map[string]any
	// Actor replaces the actor of the context if its Type is set.
	Actor Actor
	// OmitIPAndTrace writes the event without the IP address and the trace ID of the
	// request. A copy of an event of the install in a tenant uses it: these values of
	// an operator of the install are not data of the tenant.
	OmitIPAndTrace bool
}

func ptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Write inserts an audit event with q. Call it in the transaction of the change.
func Write(ctx context.Context, q *store.Q, tenantID string, e Entry) error {
	actor := e.Actor
	if actor.Type == "" {
		actor = ActorFrom(ctx)
	} else if actor.IP == "" {
		actor.IP = ActorFrom(ctx).IP
	}
	details := []byte("{}")
	if len(e.Details) > 0 {
		b, err := json.Marshal(e.Details)
		if err != nil {
			return err
		}
		details = b
	}
	ev := &store.AuditEvent{
		TenantID:   tenantID,
		ID:         id.New(id.Audit),
		Action:     e.Action,
		ActorType:  actor.Type,
		ActorID:    ptr(actor.ID),
		TargetType: e.TargetType,
		TargetID:   ptr(e.TargetID),
		CauseCodes: e.CauseCodes,
		Details:    details,
	}
	if !e.OmitIPAndTrace {
		ev.IPAddress, ev.TraceID = ptr(actor.IP), ptr(httpx.TraceID(ctx))
	}
	return q.InsertAuditEvent(ctx, ev)
}
