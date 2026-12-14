package hooks

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/oathid/oathid/internal/telemetry"
)

// The values of the circuit breaker of each hook. A tenant cannot change them.
const (
	// breakerThreshold is the number of failures in a row that opens a breaker.
	breakerThreshold = 5
	// breakerOpenTime is the time that a breaker stays open. After this time, the
	// breaker lets one trial call through.
	breakerOpenTime = 30 * time.Second
)

// The states of a breaker. The metric oathid_hook_breaker_state has these values.
const (
	breakerClosed   = 0
	breakerHalfOpen = 1
	breakerOpen     = 2
)

// errOpen tells that the breaker of the hook is open. OathID did not call the hook.
var errOpen = errors.New("hooks: the circuit breaker of the hook is open")

// The results of a call for its breaker.
type outcome int

const (
	callSucceeded outcome = iota
	callFailed
	// callIgnored: the result does not count for or against the hook, and the
	// state of the breaker does not change. This applies in two cases:
	//   - The caller canceled its context, for example because the client closed
	//     the connection. Thus a client cannot open the breaker of a healthy hook.
	//   - The response has the action deny, but does not agree with the schema.
	//     Thus such responses alone cannot open the breaker. They do not reset
	//     the count of the failures in a row.
	callIgnored
)

// outcomeOf gives the result of a call for its breaker. ctx is the context of the
// caller. It is not the context with the timeout of the hook. If the deadline of the
// caller ends before the response, the hook is too slow: that is a failure.
func outcomeOf(ctx context.Context, err error) outcome {
	switch {
	case err == nil:
		return callSucceeded
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, errDenyNotValid):
		return callIgnored
	}
	return callFailed
}

// breaker is the circuit breaker of one hook of one tenant.
type breaker struct {
	state int
	// failures is the number of failures in a row in the closed state.
	failures int
	// openedAt is the time of the last change to the open state.
	openedAt time.Time
	// trial tells that the trial call of the half-open state is in progress.
	trial bool
}

type breakerKey struct{ tenantID, hook string }

// breakers holds the circuit breakers in the memory of the process. Each process
// has its own breakers.
type breakers struct {
	mu  sync.Mutex
	now func() time.Time
	m   map[breakerKey]*breaker
}

func newBreakers(now func() time.Time) *breakers {
	return &breakers{now: now, m: map[breakerKey]*breaker{}}
}

// get returns the breaker of the key. Call it with the lock.
func (bs *breakers) get(k breakerKey) *breaker {
	b, ok := bs.m[k]
	if !ok {
		b = &breaker{}
		bs.m[k] = b
		telemetry.HookBreaker(k.hook, k.tenantID, breakerClosed)
	}
	return b
}

// set changes the state of a breaker and its metric. Call it with the lock.
func (bs *breakers) set(k breakerKey, b *breaker, state int) {
	if b.state == state {
		return
	}
	b.state = state
	telemetry.HookBreaker(k.hook, k.tenantID, state)
	switch state {
	case breakerOpen:
		slog.Warn("hook circuit breaker opened", "hook", k.hook, "tenant", k.tenantID)
	case breakerClosed:
		slog.Info("hook circuit breaker closed", "hook", k.hook, "tenant", k.tenantID)
	}
}

// allow tells if a call of the hook can start. A closed breaker lets each call
// through. An open breaker lets no call through until breakerOpenTime ends. Then the
// breaker is half-open and lets one trial call through. trial tells that the call is
// that trial call.
func (bs *breakers) allow(tenantID, hook string) (ok, trial bool) {
	k := breakerKey{tenantID: tenantID, hook: hook}
	bs.mu.Lock()
	defer bs.mu.Unlock()
	b := bs.get(k)
	switch b.state {
	case breakerClosed:
		return true, false
	case breakerOpen:
		if bs.now().Sub(b.openedAt) < breakerOpenTime {
			return false, false
		}
		bs.set(k, b, breakerHalfOpen)
	}
	if b.trial {
		return false, false
	}
	b.trial = true
	return true, true
}

// done records the result of a call that allow let through. When the breaker is
// open or half-open, only the result of the trial call changes the state. The result
// of a call that started before the breaker opened does not change it.
func (bs *breakers) done(tenantID, hook string, trial bool, r outcome) {
	k := breakerKey{tenantID: tenantID, hook: hook}
	bs.mu.Lock()
	defer bs.mu.Unlock()
	b := bs.get(k)
	if trial {
		b.trial = false
	}
	if r == callIgnored || (b.state != breakerClosed && !(trial && b.state == breakerHalfOpen)) {
		return
	}
	if r == callSucceeded {
		b.failures = 0
		bs.set(k, b, breakerClosed)
		return
	}
	if b.state == breakerClosed {
		b.failures++
		if b.failures < breakerThreshold {
			return
		}
	}
	b.failures = 0
	b.openedAt = bs.now()
	bs.set(k, b, breakerOpen)
}
