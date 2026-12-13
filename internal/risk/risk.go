// Package risk evaluates each flow step and each token refresh with local signals.
// It applies the risk policy of the tenant and writes cause codes.
package risk

import (
	"context"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/store"
)

// The actions.
const (
	Allow = "allow"
	Delay = "delay"
	Block = "block"
)

// The cause codes.
const (
	CauseIPVelocity         = "ip_velocity"
	CauseIdentifierVelocity = "identifier_velocity"
	CauseIPIdentifiers      = "ip_identifiers"
	CauseCodeGuessing       = "code_guessing"
	CauseIdentityLocked     = "identity_locked"
	CauseRefreshReuse       = "refresh_token_reuse"
)

// The operations.
const (
	OpFlowSubmit   = "flow_submit"
	OpTokenRefresh = "token_refresh"
)

// The kinds of signals in the store.
const (
	sigIPSubmit         = "ip_submit"
	sigIdentifierSubmit = "identifier_submit"
	sigIPIdentifier     = "ip_identifier"
	sigCodeFailure      = "code_failure"
)

// Input is the context of one evaluation.
type Input struct {
	Operation  string
	IP         string
	Identifier string
	IdentityID string
	FlowID     string
	SessionID  string
}

// Decision is the result of one evaluation.
type Decision struct {
	Action     string
	CauseCodes []string
	Delay      time.Duration
}

// Engine is the risk engine.
type Engine struct {
	Store *store.Store
	now   func() time.Time
}

// New makes a risk engine.
func New(s *store.Store) *Engine { return &Engine{Store: s, now: time.Now} }

func rank(a string) int {
	switch a {
	case Block:
		return 2
	case Delay:
		return 1
	}
	return 0
}

func (d *Decision) add(action, cause string) {
	if action == Allow {
		return
	}
	d.CauseCodes = append(d.CauseCodes, cause)
	if rank(action) > rank(d.Action) {
		d.Action = action
	}
}

func velocity(r store.VelocityRule, n int) string {
	switch {
	case r.BlockThreshold > 0 && n >= r.BlockThreshold:
		return Block
	case r.DelayThreshold > 0 && n >= r.DelayThreshold:
		return Delay
	}
	return Allow
}

func window(r store.VelocityRule) time.Duration {
	if r.WindowSeconds <= 0 {
		return 5 * time.Minute
	}
	return time.Duration(r.WindowSeconds) * time.Second
}

// Evaluate records the signals of a flow submit and returns the decision. A decision
// other than allow writes an audit event and the oathid.risk.decision event.
func (e *Engine) Evaluate(ctx context.Context, t *store.Tenant, in Input) (Decision, error) {
	now := e.now().UTC()
	d := Decision{Action: Allow}
	pol, err := e.Store.Q().GetRiskPolicy(ctx, t.ID)
	if err != nil {
		return d, err
	}
	p := pol.Policy
	err = e.Store.Tx(ctx, func(q *store.Q) error {
		if in.IP != "" {
			if err := q.InsertRiskSignal(ctx, t.ID, sigIPSubmit, in.IP, "", now); err != nil {
				return err
			}
			n, err := q.CountRiskSignals(ctx, t.ID, sigIPSubmit, in.IP, now.Add(-window(p.IPVelocity)))
			if err != nil {
				return err
			}
			d.add(velocity(p.IPVelocity, n), CauseIPVelocity)
			if in.Identifier != "" {
				if err := q.InsertRiskSignal(ctx, t.ID, sigIPIdentifier, in.IP, in.Identifier, now); err != nil {
					return err
				}
				n, err := q.CountDistinctRiskValues(ctx, t.ID, sigIPIdentifier, in.IP, now.Add(-window(p.IPIdentifiers)))
				if err != nil {
					return err
				}
				d.add(velocity(p.IPIdentifiers, n), CauseIPIdentifiers)
			}
		}
		if in.Identifier != "" {
			if err := q.InsertRiskSignal(ctx, t.ID, sigIdentifierSubmit, in.Identifier, "", now); err != nil {
				return err
			}
			n, err := q.CountRiskSignals(ctx, t.ID, sigIdentifierSubmit, in.Identifier, now.Add(-window(p.IdentifierVelocity)))
			if err != nil {
				return err
			}
			d.add(velocity(p.IdentifierVelocity, n), CauseIdentifierVelocity)
		}
		if d.Action == Allow {
			return nil
		}
		if d.Action == Delay {
			d.Delay = time.Duration(p.DelayMS) * time.Millisecond
		}
		return e.record(ctx, q, t.ID, in, d, nil)
	})
	return d, err
}

// record writes the audit event and the oathid.risk.decision event of a decision.
func (e *Engine) record(ctx context.Context, q *store.Q, tenantID string, in Input, d Decision, lockedUntil *time.Time) error {
	op := in.Operation
	if op == "" {
		op = OpFlowSubmit
	}
	target, targetID := "flow", in.FlowID
	if in.IdentityID != "" {
		target, targetID = "identity", in.IdentityID
	}
	details := map[string]any{"action": d.Action, "operation": op}
	if lockedUntil != nil {
		details["locked_until"] = lockedUntil.Format(time.RFC3339)
	}
	if err := audit.Write(ctx, q, tenantID, audit.Entry{
		Action: "risk.decision", TargetType: target, TargetID: targetID, CauseCodes: d.CauseCodes, Details: details,
	}); err != nil {
		return err
	}
	return events.Emit(ctx, q, tenantID, events.RiskDecision, in.IdentityID, map[string]any{
		"action": d.Action, "cause_codes": d.CauseCodes, "operation": op,
		"flow_id": nilIfEmpty(in.FlowID), "identity_id": nilIfEmpty(in.IdentityID),
		"session_id": nilIfEmpty(in.SessionID), "ip_address": nilIfEmpty(in.IP), "locked_until": lockedUntil,
	})
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// CodeFailure records an incorrect code for an identity. After the maximum number of
// failures in the lock window, it locks the identity and returns the end of the
// lock. Call it in a transaction.
func (e *Engine) CodeFailure(ctx context.Context, q *store.Q, t *store.Tenant, in Input) (*time.Time, error) {
	if in.IdentityID == "" {
		return nil, nil
	}
	now := e.now().UTC()
	pol, err := q.GetRiskPolicy(ctx, t.ID)
	if err != nil {
		return nil, err
	}
	rule := pol.Policy.CodeGuessing
	if rule.MaxFailures <= 0 {
		return nil, nil
	}
	lock := time.Duration(rule.LockSeconds) * time.Second
	if lock <= 0 {
		lock = 15 * time.Minute
	}
	if err := q.InsertRiskSignal(ctx, t.ID, sigCodeFailure, in.IdentityID, in.FlowID, now); err != nil {
		return nil, err
	}
	n, err := q.CountRiskSignals(ctx, t.ID, sigCodeFailure, in.IdentityID, now.Add(-lock))
	if err != nil {
		return nil, err
	}
	if n < rule.MaxFailures {
		return nil, nil
	}
	until := now.Add(lock)
	if err := q.LockIdentity(ctx, t.ID, in.IdentityID, until, CauseCodeGuessing); err != nil {
		return nil, err
	}
	in.Operation = OpFlowSubmit
	if err := e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{CauseCodeGuessing}}, &until); err != nil {
		return nil, err
	}
	return &until, nil
}

// Locked records a submit for a locked identity: a block with the cause code
// identity_locked. Call it in a transaction.
func (e *Engine) Locked(ctx context.Context, q *store.Q, t *store.Tenant, in Input) error {
	return e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{CauseIdentityLocked}}, nil)
}

// Unlock removes the lock of an identity and its code failures. Call it in a
// transaction.
func (e *Engine) Unlock(ctx context.Context, q *store.Q, tenantID, identityID string) error {
	if err := q.UnlockIdentity(ctx, tenantID, identityID); err != nil {
		return err
	}
	return q.DeleteRiskSignals(ctx, tenantID, sigCodeFailure, identityID)
}

// RefreshReuse records the reuse of a refresh token: a block with the cause code
// refresh_token_reuse. Call it in a transaction.
func (e *Engine) RefreshReuse(ctx context.Context, q *store.Q, t *store.Tenant, in Input) error {
	in.Operation = OpTokenRefresh
	return e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{CauseRefreshReuse}}, nil)
}
