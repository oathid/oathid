// Package risk evaluates each flow step and each token refresh with local signals.
// It applies the risk policy of the tenant and writes cause codes.
package risk

import (
	"context"
	"math"
	"net/netip"
	"slices"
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
	CauseCodeSendVelocity   = "code_send_velocity"
	CauseIdentityLocked     = "identity_locked"
	CauseRefreshReuse       = "refresh_token_reuse"
	CauseTOTPGuessing       = "totp_guessing"
	CauseRecoveryGuessing   = "recovery_code_guessing"
	CauseCodeReuse          = "authorization_code_reuse"
	// CausePasswordGuessing is incorrect passwords for one identifier, and
	// CausePasswordSpraying is incorrect passwords for many identifiers from one
	// source.
	CausePasswordGuessing = "password_guessing"
	CausePasswordSpraying = "password_spraying"
	// CauseSMSCodeGuessing is incorrect SMS codes. The rule of the email codes
	// applies to them (record 0027), with the same signals.
	CauseSMSCodeGuessing = "sms_code_guessing"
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
	// sigCodeFailure is an incorrect email code for an identifier. These signals
	// give the delay for the identifier.
	sigCodeFailure = "code_failure"
	// The incorrect email codes from one source, and the blocks of that source.
	sigCodeFailureIP      = "code_failure_ip"
	sigCodeFailureNetwork = "code_failure_network"
	sigCodeBlockIP        = "code_block_ip"
	sigCodeBlockNetwork   = "code_block_network"
	// sigCodeSent is a code that OathID issued for an identifier, and
	// sigCodeSendNotice the risk decision when the identifier passed the free codes.
	sigCodeSent       = "code_sent"
	sigCodeSendNotice = "code_send_notice"
	// sigPasswordFailure is an incorrect password for an identifier. These signals
	// give the delay for the identifier.
	sigPasswordFailure = "password_failure"
	// The incorrect passwords from one source, with the identifier in the value, and
	// the blocks of that source for each cause code.
	sigPasswordFailureIP        = "password_failure_ip"
	sigPasswordFailureNetwork   = "password_failure_network"
	sigPasswordGuessingBlockIP  = "password_guessing_block_ip"
	sigPasswordGuessingBlockNet = "password_guessing_block_network"
	sigPasswordSprayingBlockIP  = "password_spraying_block_ip"
	sigPasswordSprayingBlockNet = "password_spraying_block_network"
)

// The window of the code sends for an identifier, and the unit of the wait.
const (
	codeSendWindow = 24 * time.Hour
	codeSendUnit   = time.Minute
)

// The numbers of the code_guessing rule that the policy does not give.
const (
	// networkFactor multiplies max_failures for the block of a network.
	networkFactor = 3
	// freeCodeFailures is the number of incorrect codes for an identifier in the
	// window that add no delay.
	freeCodeFailures = 2
	// maxCodeDelay is the maximum delay for an identifier. It stays below the usual
	// timeouts of proxies and clients, thus the owner gets a response.
	maxCodeDelay = 10 * time.Second
	// blockSearch is the age of the oldest block signal that the engine reads. The
	// cleanup removes signals after one day.
	blockSearch = 24 * time.Hour
	// blockLayout is the layout of the end of a block in the value of a block signal.
	// The values have one length, thus they compare as text in time sequence.
	blockLayout = "2006-01-02T15:04:05.000000000Z"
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
	// CodeSubmit tells that the submit sends an email code for the identifier.
	CodeSubmit bool
	// CodeResend tells that the submit requests a new email code.
	CodeResend bool
	// CodeKey is the key of the incorrect codes of the submit, if it is not the
	// identifier: for example the identity of a change of the email address.
	CodeKey string
	// NewAddressCode tells that the submit sends a code to a new address of the
	// identity (the change of the email address). The rule identifier_velocity can
	// block it: the block protects the owner of that address against emails, and it
	// stops no sign-in.
	NewAddressCode bool
	// CodeCause is the cause code of the code_guessing rule for the submit. The
	// default is code_guessing. A recovery code before a first factor (the recovery
	// flow) gives recovery_code_guessing, and an SMS code gives sms_code_guessing.
	// The rule of the email codes applies to them, with the same signals.
	CodeCause string
	// DeviceID is the known device of the submit (issue #142): a valid device cookie
	// of the identity of the code address. The submit then uses the counters of the
	// device:
	//   - Its code sends, incorrect codes and submits do not count for the
	//     identifier or the source.
	//   - The counters of the identifier and the block of the source do not apply.
	// The limit of tries for each code stays. A code to a new address and a recovery
	// code never use the counters of a device. An SMS code uses them, as an email
	// code.
	DeviceID string
	// PasswordSubmit tells that the submit sends a password for the identifier. The
	// password rules apply to it (PasswordFailure).
	PasswordSubmit bool
}

// codeCause returns the cause code of the code_guessing rule for the input.
func codeCause(in Input) string {
	if in.CodeCause != "" {
		return in.CodeCause
	}
	return CauseCodeGuessing
}

// device returns the device whose counters the submit uses, or an empty string. The
// counters of a device apply only to the email codes and the SMS codes for a current
// address of the identity.
func (in Input) device() string {
	if in.NewAddressCode || in.CodeKey != "" || (in.CodeCause != "" && in.CodeCause != CauseSMSCodeGuessing) {
		return ""
	}
	return in.DeviceID
}

// Decision is the result of one evaluation.
type Decision struct {
	Action     string
	CauseCodes []string
	Delay      time.Duration
	// Until is the end of a block of the source after incorrect codes, or zero.
	Until time.Time
}

// Engine is the risk engine.
type Engine struct {
	Store *store.Store
	now   func() time.Time
}

// New makes a risk engine.
func New(s *store.Store) *Engine { return &Engine{Store: s, now: time.Now} }

// SetClock sets the clock of the engine. Tests use it.
func (e *Engine) SetClock(now func() time.Time) { e.now = now }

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
	if !slices.Contains(d.CauseCodes, cause) {
		d.CauseCodes = append(d.CauseCodes, cause)
	}
	if rank(action) > rank(d.Action) {
		d.Action = action
	}
}

// identifierAction limits the action of a rule for one identifier to delay. A rule
// for one identifier never blocks a submit that can sign in, because anybody who
// knows the identifier can then stop all sign-ins of its owner (record 0023). A
// submit that sends a code to a new address of an identity can get block.
func identifierAction(a string, in Input) string {
	if a == Block && !in.NewAddressCode {
		return Delay
	}
	return a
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
			// A known device has its own count of submits.
			key := in.Identifier
			if dev := in.device(); dev != "" {
				key = dev
			}
			if err := q.InsertRiskSignal(ctx, t.ID, sigIdentifierSubmit, key, "", now); err != nil {
				return err
			}
			n, err := q.CountRiskSignals(ctx, t.ID, sigIdentifierSubmit, key, now.Add(-window(p.IdentifierVelocity)))
			if err != nil {
				return err
			}
			d.add(identifierAction(velocity(p.IdentifierVelocity, n), in), CauseIdentifierVelocity)
		}
		velocityDelay := d.Action == Delay
		codeDelay, err := e.codeGuessing(ctx, q, t, p, in, now, &d)
		if err != nil {
			return err
		}
		passwordDelay, err := e.passwordGuessing(ctx, q, t, p, in, now, &d)
		if err != nil {
			return err
		}
		switch d.Action {
		case Allow:
			return nil
		case Delay:
			d.Delay = max(codeDelay, passwordDelay)
			if base := time.Duration(p.DelayMS) * time.Millisecond; velocityDelay && base > d.Delay {
				d.Delay = base
			}
		}
		return e.record(ctx, q, t.ID, in, d, nil)
	})
	return d, err
}

// codeGuessing applies the code_guessing rule to a submit. A code submit or a resend
// from a source with a block after incorrect codes gets block. The block does not
// apply to other submits: the start of a flow, the identifier step, passkeys and
// other methods stay possible. It also does not apply to a submit of a known device.
// A code submit for an identifier (or a known device) with incorrect codes in the
// window gets delay, and the function returns the delay.
func (e *Engine) codeGuessing(ctx context.Context, q *store.Q, t *store.Tenant, p store.RiskPolicyDoc, in Input, now time.Time, d *Decision) (time.Duration, error) {
	rule := p.CodeGuessing
	if rule.MaxFailures <= 0 {
		return 0, nil
	}
	window := codeWindow(rule)
	if (in.CodeSubmit || in.CodeResend) && in.device() == "" {
		until, err := sourceBlock(ctx, q, t, in.IP, rule, now)
		if err != nil {
			return 0, err
		}
		if !until.IsZero() {
			d.add(Block, codeCause(in))
			d.Until = until
		}
	}
	key := failureKey(in)
	if !in.CodeSubmit || key == "" {
		return 0, nil
	}
	n, err := q.CountRiskSignals(ctx, t.ID, sigCodeFailure, key, now.Add(-window))
	if err != nil {
		return 0, err
	}
	delay, ok := CodeDelay(n, time.Duration(p.DelayMS)*time.Millisecond)
	if ok {
		d.add(Delay, codeCause(in))
	}
	return delay, nil
}

// sourceBlock returns the end of the block of the source of an IP address after
// incorrect codes, or zero if the source has no block. A block signal keeps the end
// of the block. Thus a subsequent change of lock_seconds does not change a block.
func sourceBlock(ctx context.Context, q *store.Q, t *store.Tenant, ip string, rule store.CodeGuessingRule, now time.Time) (time.Time, error) {
	var until time.Time
	for _, src := range sources(ip, rule.MaxFailures) {
		v, ok, err := q.MaxRiskSignalValue(ctx, t.ID, src.block, src.key, now.Add(-blockSearch))
		if err != nil {
			return time.Time{}, err
		}
		if !ok {
			continue
		}
		end, err := time.Parse(blockLayout, v)
		if err != nil {
			continue
		}
		if end.After(now) && end.After(until) {
			until = end
		}
	}
	return until, nil
}

// SourceBlocked tells if the source of a code submit has a block after incorrect
// codes. The flow calls it in its transaction, immediately before the code check.
// Thus a submit that the risk engine evaluated before the block started gets no code
// check.
// A blocked submit records a block decision with the cause code of the input
// (codeCause). It returns the end of the block, or nil. The block of a source does
// not apply to a submit of a known device. Call it in a transaction.
func (e *Engine) SourceBlocked(ctx context.Context, q *store.Q, t *store.Tenant, in Input) (*time.Time, error) {
	if in.device() != "" {
		return nil, nil
	}
	rule, _, err := e.codeRule(ctx, q, t)
	if err != nil || rule.MaxFailures <= 0 {
		return nil, err
	}
	until, err := sourceBlock(ctx, q, t, in.IP, rule, e.now().UTC())
	if err != nil || until.IsZero() {
		return nil, err
	}
	in.Operation = OpFlowSubmit
	if err := e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{codeCause(in)}, Until: until}, nil); err != nil {
		return nil, err
	}
	return &until, nil
}

// CodeDelay returns the delay of a code submit for an identifier with n incorrect
// codes in the window. Up to freeCodeFailures incorrect codes, no delay applies.
// After one more incorrect code, the delay is base. It doubles for each more
// incorrect code, to maxCodeDelay. The second
// result is false if no delay applies.
func CodeDelay(n int, base time.Duration) (time.Duration, bool) {
	if n <= freeCodeFailures {
		return 0, false
	}
	if base <= 0 {
		return 0, true
	}
	delay := base
	for i := freeCodeFailures + 1; i < n && delay < maxCodeDelay; i++ {
		delay *= 2
	}
	return min(delay, maxCodeDelay), true
}

// source is one source of code submits: an IP address or its network.
type source struct {
	failure, block, key string
	threshold           int
}

// sources returns the sources of an IP address: the address and its network (the
// /24 of an IPv4 address, the /64 of an IPv6 address). The network gets a higher
// threshold, because more persons can share it.
func sources(ip string, maxFailures int) []source {
	if ip == "" {
		return nil
	}
	out := []source{{failure: sigCodeFailureIP, block: sigCodeBlockIP, key: ip, threshold: maxFailures}}
	if n := network(ip); n != "" {
		threshold := math.MaxInt
		if maxFailures <= math.MaxInt/networkFactor {
			threshold = networkFactor * maxFailures
		}
		out = append(out, source{failure: sigCodeFailureNetwork, block: sigCodeBlockNetwork, key: n, threshold: threshold})
	}
	return out
}

// network returns the network of an IP address: the /24 of an IPv4 address, the
// /64 of an IPv6 address, or an empty string.
func network(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap().WithZone("")
	bits := 64
	if a.Is4() {
		bits = 24
	}
	pfx, err := a.Prefix(bits)
	if err != nil {
		return ""
	}
	return pfx.String()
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
	if d.Action == Block && !d.Until.IsZero() {
		details["blocked_until"] = d.Until.UTC().Format(time.RFC3339)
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

// codeWindow returns the window of the code_guessing rule. It is also the time of
// a block.
func codeWindow(rule store.CodeGuessingRule) time.Duration {
	if rule.LockSeconds <= 0 {
		return 15 * time.Minute
	}
	return time.Duration(rule.LockSeconds) * time.Second
}

func (e *Engine) codeRule(ctx context.Context, q *store.Q, t *store.Tenant) (store.CodeGuessingRule, time.Duration, error) {
	pol, err := q.GetRiskPolicy(ctx, t.ID)
	if err != nil {
		return store.CodeGuessingRule{}, 0, err
	}
	rule := pol.Policy.CodeGuessing
	return rule, codeWindow(rule), nil
}

// CodeSend examines a request for a new code for an identifier (an email address),
// known or unknown: the code of a new flow, a resend, a code as a second factor, or
// the code of a change of the email address.
//
// The first free_codes codes in 24 hours have no wait. Before code number
// free_codes + k (k >= 1), at least min(2^k minutes, max_code_wait_seconds) must
// pass after the previous code. CodeSend returns the time that is left to wait, or
// zero. With zero, it records the code: the caller must issue it.
//
// When the identifier gets more than the free number of codes, CodeSend records a
// delay decision with the cause code code_send_velocity, one time in 24 hours. Call
// it in a transaction: it locks the identifier until the transaction ends, thus
// parallel requests count correctly.
//
// A known device has its own codes, with the same rule: the key is the device, not
// the identifier. Its codes do not count for the identifier, and the wait of the
// identifier does not apply to it.
func (e *Engine) CodeSend(ctx context.Context, q *store.Q, t *store.Tenant, in Input) (time.Duration, error) {
	key := in.Identifier
	if key == "" {
		return 0, nil
	}
	if dev := in.device(); dev != "" {
		key = dev
	}
	if err := q.LockKey(ctx, "code_send:"+t.ID+":"+key); err != nil {
		return 0, err
	}
	now := e.now().UTC()
	rule, _, err := e.codeRule(ctx, q, t)
	if err != nil {
		return 0, err
	}
	since := now.Add(-codeSendWindow)
	n, err := q.CountRiskSignals(ctx, t.ID, sigCodeSent, key, since)
	if err != nil {
		return 0, err
	}
	if k := n + 1 - rule.Free(); k >= 1 {
		if _, noticed, err := q.LatestRiskSignal(ctx, t.ID, sigCodeSendNotice, key, since); err != nil {
			return 0, err
		} else if !noticed {
			if err := q.InsertRiskSignal(ctx, t.ID, sigCodeSendNotice, key, in.FlowID, now); err != nil {
				return 0, err
			}
			in.Operation = OpFlowSubmit
			if err := e.record(ctx, q, t.ID, in, Decision{Action: Delay, CauseCodes: []string{CauseCodeSendVelocity}}, nil); err != nil {
				return 0, err
			}
		}
		if wait := CodeSendWait(k, rule.MaxCodeWait()); wait > 0 {
			last, ok, err := q.LatestRiskSignal(ctx, t.ID, sigCodeSent, key, since)
			if err != nil {
				return 0, err
			}
			if left := last.Add(wait).Sub(now); ok && left > 0 {
				return left, nil
			}
		}
	}
	return 0, q.InsertRiskSignal(ctx, t.ID, sigCodeSent, key, in.FlowID, now)
}

// CodeSendWait returns the wait before code number free_codes + k: 2^k minutes, to
// the maximum. A maximum of zero gives no wait.
func CodeSendWait(k int, maxWait time.Duration) time.Duration {
	if k < 1 || maxWait <= 0 {
		return 0
	}
	wait := codeSendUnit
	for i := 0; i < k && wait < maxWait; i++ {
		wait *= 2
	}
	return min(wait, maxWait)
}

// failureKey is the key of the code failures of an identifier: the normalized
// identifier. Thus a known and an unknown identifier get the same responses, and the
// responses do not tell which accounts exist. A known device has its own key.
func failureKey(in Input) string {
	if dev := in.device(); dev != "" {
		return dev
	}
	if in.CodeKey != "" {
		return in.CodeKey
	}
	if in.Identifier != "" {
		return in.Identifier
	}
	return in.IdentityID
}

// CodeFailure records an incorrect email code for an identifier and its source.
// The code failures of an identifier add a delay to its next code submits, but they
// never lock the identifier (record 0023). After max_failures incorrect codes from
// one IP address in the window (networkFactor times as many from one network), the
// email-code submits of the source get a block for the window. Then CodeFailure records a block decision with
// the cause code of the input (codeCause) and returns the end of the block. Other sources for
// the same identifier stay possible. An incorrect code of a known device counts only
// for the device: not for the identifier and not for the source. Call it in a
// transaction.
func (e *Engine) CodeFailure(ctx context.Context, q *store.Q, t *store.Tenant, in Input) (*time.Time, error) {
	now := e.now().UTC()
	rule, window, err := e.codeRule(ctx, q, t)
	if err != nil || rule.MaxFailures <= 0 {
		return nil, err
	}
	if key := failureKey(in); key != "" {
		if err := q.InsertRiskSignal(ctx, t.ID, sigCodeFailure, key, in.FlowID, now); err != nil {
			return nil, err
		}
	}
	if in.device() != "" {
		return nil, nil
	}
	blocked := false
	// The cleanup removes signals after one day, thus a block lasts at most one day.
	until := now.Add(min(window, blockSearch))
	for _, src := range sources(in.IP, rule.MaxFailures) {
		if err := q.InsertRiskSignal(ctx, t.ID, src.failure, src.key, in.FlowID, now); err != nil {
			return nil, err
		}
		n, err := q.CountRiskSignals(ctx, t.ID, src.failure, src.key, now.Add(-window))
		if err != nil {
			return nil, err
		}
		if n < src.threshold {
			continue
		}
		if err := q.InsertRiskSignal(ctx, t.ID, src.block, src.key, until.UTC().Format(blockLayout), now); err != nil {
			return nil, err
		}
		blocked = true
	}
	if !blocked {
		return nil, nil
	}
	in.Operation = OpFlowSubmit
	if err := e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{codeCause(in)}, Until: until}, nil); err != nil {
		return nil, err
	}
	return &until, nil
}

// Unlock removes the lock of an identity, the code failures, the code sends and the
// incorrect passwords of its identifiers and of its known devices, and the incorrect
// second-factor codes of the identity. Thus it also removes the delays and the code
// waits of its identifiers and devices. It does not remove the block of a source.
// Call it in a transaction.
func (e *Engine) Unlock(ctx context.Context, q *store.Q, tenantID, identityID string) error {
	if err := q.UnlockIdentity(ctx, tenantID, identityID); err != nil {
		return err
	}
	// An unverified identifier from a hook or a connection can be the address of a
	// different person: its counters stay (record 0032, item 12).
	keys, err := q.ListIdentityAddresses(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	devices, err := q.ListDeviceIDs(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	for _, key := range append(keys, devices...) {
		for _, kind := range []string{sigCodeFailure, sigCodeSent, sigCodeSendNotice, sigPasswordFailure} {
			if err := q.DeleteRiskSignals(ctx, tenantID, kind, key); err != nil {
				return err
			}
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
