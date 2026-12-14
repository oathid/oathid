package risk

import (
	"context"
	"math"
	"time"

	"github.com/oathid/oathid/internal/store"
)

// The password rules follow the rule of the email codes (record 0027). The
// code_guessing rule of the policy gives the numbers: max_failures, lock_seconds and
// delay_ms.
//
//   - Each identifier, known or unknown: no lock. From the third incorrect password
//     for the identifier in lock_seconds, each password submit for it gets a delay
//     with the cause code password_guessing (CodeDelay).
//   - Each source: after max_failures incorrect passwords from one IP address in
//     lock_seconds, the password submits of that address get a block for lock_seconds,
//     with the cause code password_guessing. After incorrect passwords for
//     sprayThreshold different identifiers, the block comes earlier, with the cause
//     code password_spraying. A network (IPv4 /24, IPv6 /64) has networkFactor times
//     the thresholds.
//   - A block stops only the password submits of the source. The other methods stay
//     possible.
//   - A known device (issue #142) has its own count of incorrect passwords. The block
//     of a source does not apply to it.

// sprayThreshold returns the number of different identifiers with an incorrect
// password from one IP address that gives a block with the cause code
// password_spraying: half of max_failures, rounded up, and at least 2. It is less than
// max_failures, thus an attack on many identifiers gets a block before an attack on
// one identifier.
func sprayThreshold(maxFailures int) int { return max(2, (maxFailures+1)/2) }

// passwordSource is one source of password submits: an IP address or its network.
type passwordSource struct {
	failure, guessingBlock, sprayingBlock, key string
	// threshold is the number of incorrect passwords that blocks the source, and
	// spray the number of different identifiers.
	threshold, spray int
}

// passwordSources returns the sources of an IP address for the password rules.
func passwordSources(ip string, maxFailures int) []passwordSource {
	var out []passwordSource
	for _, s := range sources(ip, maxFailures) {
		ps := passwordSource{key: s.key, threshold: s.threshold, spray: sprayThreshold(maxFailures)}
		if s.failure == sigCodeFailureIP {
			ps.failure, ps.guessingBlock, ps.sprayingBlock = sigPasswordFailureIP, sigPasswordGuessingBlockIP, sigPasswordSprayingBlockIP
		} else {
			ps.failure, ps.guessingBlock, ps.sprayingBlock = sigPasswordFailureNetwork, sigPasswordGuessingBlockNet, sigPasswordSprayingBlockNet
			if ps.spray <= math.MaxInt/networkFactor {
				ps.spray *= networkFactor
			} else {
				ps.spray = math.MaxInt
			}
		}
		out = append(out, ps)
	}
	return out
}

// passwordBlock returns the end of the block of the password submits of an IP
// address and its cause code, or zero if the source has no block.
func passwordBlock(ctx context.Context, q *store.Q, t *store.Tenant, ip string, rule store.CodeGuessingRule, now time.Time) (time.Time, string, error) {
	var until time.Time
	cause := ""
	for _, src := range passwordSources(ip, rule.MaxFailures) {
		for _, b := range []struct{ kind, cause string }{
			{src.sprayingBlock, CausePasswordSpraying}, {src.guessingBlock, CausePasswordGuessing},
		} {
			v, ok, err := q.MaxRiskSignalValue(ctx, t.ID, b.kind, src.key, now.Add(-blockSearch))
			if err != nil {
				return time.Time{}, "", err
			}
			if !ok {
				continue
			}
			end, err := time.Parse(blockLayout, v)
			if err != nil {
				continue
			}
			if end.After(now) && end.After(until) {
				until, cause = end, b.cause
			}
		}
	}
	return until, cause, nil
}

// passwordGuessing applies the password rules to a password submit in Evaluate. A
// source with a block gets block. A submit for an identifier (or a known device) with
// incorrect passwords in the window gets delay, and the function returns the delay.
func (e *Engine) passwordGuessing(ctx context.Context, q *store.Q, t *store.Tenant, p store.RiskPolicyDoc, in Input, now time.Time, d *Decision) (time.Duration, error) {
	rule := p.CodeGuessing
	if !in.PasswordSubmit || rule.MaxFailures <= 0 {
		return 0, nil
	}
	if in.device() == "" {
		until, cause, err := passwordBlock(ctx, q, t, in.IP, rule, now)
		if err != nil {
			return 0, err
		}
		if !until.IsZero() {
			d.add(Block, cause)
			d.Until = until
		}
	}
	key := failureKey(in)
	if key == "" {
		return 0, nil
	}
	n, err := q.CountRiskSignals(ctx, t.ID, sigPasswordFailure, key, now.Add(-codeWindow(rule)))
	if err != nil {
		return 0, err
	}
	delay, ok := CodeDelay(n, time.Duration(p.DelayMS)*time.Millisecond)
	if ok {
		d.add(Delay, CausePasswordGuessing)
	}
	return delay, nil
}

// PasswordBlocked tells if the source of a password submit has a block after
// incorrect passwords. The flow calls it in its transaction, immediately before the
// password check. Thus a submit that the risk engine evaluated before the block
// started gets no password check. A blocked submit records a block decision with the
// cause code of the block. It returns the end of the block, or nil. The block does not
// apply to a known device. Call it in a transaction.
func (e *Engine) PasswordBlocked(ctx context.Context, q *store.Q, t *store.Tenant, in Input) (*time.Time, error) {
	if in.device() != "" {
		return nil, nil
	}
	rule, _, err := e.codeRule(ctx, q, t)
	if err != nil || rule.MaxFailures <= 0 {
		return nil, err
	}
	until, cause, err := passwordBlock(ctx, q, t, in.IP, rule, e.now().UTC())
	if err != nil || until.IsZero() {
		return nil, err
	}
	in.Operation = OpFlowSubmit
	if err := e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{cause}, Until: until}, nil); err != nil {
		return nil, err
	}
	return &until, nil
}

// PasswordFailure records an incorrect password for an identifier, known or unknown,
// and for its source. The incorrect passwords of an identifier add a delay to its next
// password submits, but they never lock the identifier (record 0023). When the
// source gets to a threshold, PasswordFailure blocks the password submits of the
// source for the window, records a block decision with the cause code
// password_spraying or password_guessing, and returns the end of the block. An
// incorrect password of a known device counts only for the device. Call it in a
// transaction.
func (e *Engine) PasswordFailure(ctx context.Context, q *store.Q, t *store.Tenant, in Input) (*time.Time, error) {
	now := e.now().UTC()
	rule, window, err := e.codeRule(ctx, q, t)
	if err != nil || rule.MaxFailures <= 0 {
		return nil, err
	}
	if key := failureKey(in); key != "" {
		if err := q.InsertRiskSignal(ctx, t.ID, sigPasswordFailure, key, in.FlowID, now); err != nil {
			return nil, err
		}
	}
	if in.device() != "" {
		return nil, nil
	}
	cause := ""
	// The cleanup removes signals after one day, thus a block lasts at most one day.
	until := now.Add(min(window, blockSearch))
	for _, src := range passwordSources(in.IP, rule.MaxFailures) {
		if err := q.InsertRiskSignal(ctx, t.ID, src.failure, src.key, in.Identifier, now); err != nil {
			return nil, err
		}
		since := now.Add(-window)
		identifiers, err := q.CountDistinctRiskValues(ctx, t.ID, src.failure, src.key, since)
		if err != nil {
			return nil, err
		}
		block, c := "", ""
		if identifiers >= src.spray {
			block, c = src.sprayingBlock, CausePasswordSpraying
		} else {
			n, err := q.CountRiskSignals(ctx, t.ID, src.failure, src.key, since)
			if err != nil {
				return nil, err
			}
			if n >= src.threshold {
				block, c = src.guessingBlock, CausePasswordGuessing
			}
		}
		if block == "" {
			continue
		}
		if err := q.InsertRiskSignal(ctx, t.ID, block, src.key, until.UTC().Format(blockLayout), now); err != nil {
			return nil, err
		}
		if cause != CausePasswordSpraying {
			cause = c
		}
	}
	if cause == "" {
		return nil, nil
	}
	in.Operation = OpFlowSubmit
	if err := e.record(ctx, q, t.ID, in, Decision{Action: Block, CauseCodes: []string{cause}, Until: until}, nil); err != nil {
		return nil, err
	}
	return &until, nil
}
