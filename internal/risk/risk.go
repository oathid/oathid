// Package risk evaluates each flow step and each token refresh with local signals.
// It applies the risk policy of the tenant and writes cause codes.
package risk

import (
	"context"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/telemetry"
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
	CauseTOTPGuessing       = "totp_guessing"
	CauseRecoveryGuessing   = "recovery_code_guessing"
	CauseCodeReuse          = "authorization_code_reuse"
)

// The operations.
const (
	OpFlowSubmit   = "flow_submit"
	OpTokenRefresh = "token_refresh"
	OpTokenCode    = "token_code"
)

// The kinds of signals in the store.
const (
	sigIPSubmit         = "ip_submit"
	sigIdentifierSubmit = "identifier_submit"
	sigIPIdentifier     = "ip_identifier"
	sigCodeFailure      = "code_failure"
)

// factorSignals are the kinds of signals of incorrect second-factor codes, by cause
// code. The key of each signal is the identity ID.
var factorSignals = map[string]string{
	CauseTOTPGuessing:     "totp_failure",
	CauseRecoveryGuessing: "recovery_code_failure",
}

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
	if err := events.Emit(ctx, q, tenantID, events.RiskDecision, in.IdentityID, map[string]any{
		"action": d.Action, "cause_codes": d.CauseCodes, "operation": op,
		"flow_id": nilIfEmpty(in.FlowID), "identity_id": nilIfEmpty(in.IdentityID),
		"session_id": nilIfEmpty(in.SessionID), "ip_address": nilIfEmpty(in.IP), "locked_until": lockedUntil,
	}); err != nil {
		return err
	}
	telemetry.RiskDecision(d.Action, d.CauseCodes)
	return nil
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (e *Engine) codeRule(ctx context.Context, q *store.Q, t *store.Tenant) (store.CodeGuessingRule, time.Duration, error) {
	pol, err := q.GetRiskPolicy(ctx, t.ID)
	if err != nil {
		return store.CodeGuessingRule{}, 0, err
	}
	rule := pol.Policy.CodeGuessing
	lock := time.Duration(rule.LockSeconds) * time.Second
	if lock <= 0 {
		lock = 15 * time.Minute
	}
	return rule, lock, nil
}

// failureKey is the key of the code failures: the normalized identifier. Thus a known
// and an unknown identifier get the same responses, and the responses do not tell
// which accounts exist.
func failureKey(in Input) string {
	if in.Identifier != "" {
		return in.Identifier
	}
	return in.IdentityID
}

// CodeFailure records an incorrect code for an identifier. After the maximum number
// of failures in the lock window, it returns the end of the lock, and it locks the
// identity if the identifier belongs to one. Call it in a transaction.
func (e *Engine) CodeFailure(ctx context.Context, q *store.Q, t *store.Tenant, in Input) (*time.Time, error) {
	key := failureKey(in)
	if key == "" {
		return nil, nil
	}
	now := e.now().UTC()
	rule, lock, err := e.codeRule(ctx, q, t)
	if err != nil || rule.MaxFailures <= 0 {
		return nil, err
	}
	if err := q.InsertRiskSignal(ctx, t.ID, sigCodeFailure, key, in.FlowID, now); err != nil {
		return nil, err
	}
	n, err := q.CountRiskSignals(ctx, t.ID, sigCodeFailure, key, now.Add(-lock))
	if err != nil {
		return nil, err
	}
	if n < rule.MaxFailures {
		return nil, nil
	}
	until := now.Add(lock)
	if in.IdentityID != "" {
		if err := q.LockIdentity(ctx, t.ID, in.IdentityID, until, CauseCodeGuessing); err != nil {
			return nil, err
		}
	}
	in.Operation = OpFlowSubmit
	if err := e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{CauseCodeGuessing}}, &until); err != nil {
		return nil, err
	}
	return &until, nil
}

// IdentifierLocked returns the end of the lock of an identifier after code guesses,
// or nil. It applies also to an identifier without an identity.
func (e *Engine) IdentifierLocked(ctx context.Context, q *store.Q, t *store.Tenant, identifier string) (*time.Time, error) {
	if identifier == "" {
		return nil, nil
	}
	now := e.now().UTC()
	rule, lock, err := e.codeRule(ctx, q, t)
	if err != nil || rule.MaxFailures <= 0 {
		return nil, err
	}
	n, err := q.CountRiskSignals(ctx, t.ID, sigCodeFailure, identifier, now.Add(-lock))
	if err != nil || n < rule.MaxFailures {
		return nil, err
	}
	latest, ok, err := q.LatestRiskSignal(ctx, t.ID, sigCodeFailure, identifier, now.Add(-lock))
	if err != nil || !ok {
		return nil, err
	}
	until := latest.Add(lock)
	return &until, nil
}

// Locked records a submit for a locked identity: a block with the cause code
// identity_locked. Call it in a transaction.
func (e *Engine) Locked(ctx context.Context, q *store.Q, t *store.Tenant, in Input) error {
	return e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{CauseIdentityLocked}}, nil)
}

// Unlock removes the lock of an identity, the code failures of its identifiers and
// the incorrect second-factor codes of the identity.
// Call it in a transaction.
func (e *Engine) Unlock(ctx context.Context, q *store.Q, tenantID, identityID string) error {
	if err := q.UnlockIdentity(ctx, tenantID, identityID); err != nil {
		return err
	}
	idents, err := q.ListIdentifiers(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	for _, id := range idents {
		if err := q.DeleteRiskSignals(ctx, tenantID, sigCodeFailure, id.Value); err != nil {
			return err
		}
	}
	for _, kind := range factorSignals {
		if err := q.DeleteRiskSignals(ctx, tenantID, kind, identityID); err != nil {
			return err
		}
	}
	return q.DeleteRiskSignals(ctx, tenantID, sigCodeFailure, identityID)
}

// CodeReuse records the reuse of an authorization code: a block with the cause
// code authorization_code_reuse. Call it in a transaction.
func (e *Engine) CodeReuse(ctx context.Context, q *store.Q, t *store.Tenant, in Input) error {
	in.Operation = OpTokenCode
	return e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{CauseCodeReuse}}, nil)
}

// RefreshReuse records the reuse of a refresh token: a block with the cause code
// refresh_token_reuse. Call it in a transaction.
func (e *Engine) RefreshReuse(ctx context.Context, q *store.Q, t *store.Tenant, in Input) error {
	in.Operation = OpTokenRefresh
	return e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{CauseRefreshReuse}}, nil)
}

// FactorFailure records an incorrect second-factor code of an identity. cause is
// CauseTOTPGuessing or CauseRecoveryGuessing. The code_guessing rule of the policy
// gives the numbers. After the maximum number of failures in the window, it records a
// block decision with the cause code and returns the end of the block. It does not
// lock the identity (record 0023). Call it in a transaction.
func (e *Engine) FactorFailure(ctx context.Context, q *store.Q, t *store.Tenant, in Input, cause string) (*time.Time, error) {
	kind, ok := factorSignals[cause]
	if !ok || in.IdentityID == "" {
		return nil, nil
	}
	now := e.now().UTC()
	rule, window, err := e.codeRule(ctx, q, t)
	if err != nil || rule.MaxFailures <= 0 {
		return nil, err
	}
	if err := q.InsertRiskSignal(ctx, t.ID, kind, in.IdentityID, in.FlowID, now); err != nil {
		return nil, err
	}
	n, err := q.CountRiskSignals(ctx, t.ID, kind, in.IdentityID, now.Add(-window))
	if err != nil || n < rule.MaxFailures {
		return nil, err
	}
	until := now.Add(window)
	in.Operation = OpFlowSubmit
	if err := e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{cause}}, nil); err != nil {
		return nil, err
	}
	return &until, nil
}

// FactorBlocked tells if the incorrect second-factor codes of the identity block the
// method of the cause code. It returns the end of the block, or nil. A blocked submit
// records a block decision with the cause code. Call it in a transaction.
func (e *Engine) FactorBlocked(ctx context.Context, q *store.Q, t *store.Tenant, in Input, cause string) (*time.Time, error) {
	kind, ok := factorSignals[cause]
	if !ok || in.IdentityID == "" {
		return nil, nil
	}
	now := e.now().UTC()
	rule, window, err := e.codeRule(ctx, q, t)
	if err != nil || rule.MaxFailures <= 0 {
		return nil, err
	}
	n, err := q.CountRiskSignals(ctx, t.ID, kind, in.IdentityID, now.Add(-window))
	if err != nil || n < rule.MaxFailures {
		return nil, err
	}
	latest, ok, err := q.LatestRiskSignal(ctx, t.ID, kind, in.IdentityID, now.Add(-window))
	if err != nil || !ok {
		return nil, err
	}
	until := latest.Add(window)
	in.Operation = OpFlowSubmit
	if err := e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{cause}}, nil); err != nil {
		return nil, err
	}
	return &until, nil
}
