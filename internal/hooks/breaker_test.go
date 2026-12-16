package hooks

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/oathid/oathid/internal/store"
)

// fakeClock is the clock of the breakers in a test.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// newTestClient returns a hook client with a fake clock for its breakers.
func newTestClient() (*Client, *fakeClock) {
	clk := &fakeClock{t: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)}
	c := New(nil, testPolicy)
	c.breakers.now = clk.now
	return c, clk
}

// testHook is a hook server that counts its calls. Its mode selects the response.
type testHook struct {
	*httptest.Server
	hits atomic.Int32
	mode atomic.Value // string: "slow", "allow", "deny" or a response body
	// release ends the wait of a call in the mode "wait".
	release chan struct{}
}

func newTestHook(t *testing.T, mode string) *testHook {
	h := &testHook{release: make(chan struct{})}
	h.mode.Store(mode)
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits.Add(1)
		// Read the body. Then the server sees the end of the connection, and the
		// request context ends with the call.
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch m := h.mode.Load().(string); m {
		case "slow":
			// Wait until OathID stops the call.
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		case "wait":
			select {
			case <-h.release:
			case <-time.After(5 * time.Second):
			}
			_, _ = w.Write([]byte(`{"action":"allow"}`))
		case "allow":
			_, _ = w.Write([]byte(`{"action":"allow","access_token_claims":{"tier":"gold"}}`))
		case "deny":
			_, _ = w.Write([]byte(`{"action":"deny","message":{"key":"error.custom"}}`))
		default:
			_, _ = w.Write([]byte(m))
		}
	}))
	t.Cleanup(h.Close)
	return h
}

// breakerGauge returns the value of oathid_hook_breaker_state for the hook and the
// tenant. It also makes sure that the series has only the labels hook and tenant.
func breakerGauge(t *testing.T, hook, tenantID string) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "oathid_hook_breaker_state" {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := map[string]string{}
			for _, lp := range m.GetLabel() {
				labels[lp.GetName()] = lp.GetValue()
			}
			if len(labels) != 2 || labels["hook"] == "" || labels["tenant"] == "" {
				t.Fatalf("the breaker metric has the labels %v, want hook and tenant only", labels)
			}
			if labels["hook"] == hook && labels["tenant"] == tenantID {
				return m.GetGauge().GetValue()
			}
		}
	}
	t.Fatalf("no oathid_hook_breaker_state series for %s and %s", hook, tenantID)
	return 0
}

func tokenTenant(id, url, policy string, timeoutMS int) *store.Tenant {
	return &store.Tenant{ID: id, Settings: store.TenantSettings{Hooks: store.HookSettings{
		BeforeToken: &store.HookConfig{URL: url, TimeoutMS: timeoutMS, FailurePolicy: policy},
	}}}
}

func beforeToken(c *Client, tn *store.Tenant) (TokenResult, time.Duration, error) {
	start := time.Now()
	res, err := c.BeforeToken(context.Background(), tn, TokenRequest{GrantType: "client_credentials"})
	return res, time.Since(start), err
}

// A hook that times out: after breakerThreshold failures the breaker opens. Then the
// failure policy applies immediately, without a call and without the timeout. When
// the hook operates again, the trial call after breakerOpenTime closes the breaker.
func TestBreakerOpensAfterTimeoutsAndCloses(t *testing.T) {
	c, clk := newTestClient()
	hook := newTestHook(t, "slow")
	const timeoutMS = 200
	closed := tokenTenant("ten_breaker_timeout", hook.URL, "fail_closed", timeoutMS)
	for i := range breakerThreshold {
		_, took, err := beforeToken(c, closed)
		if !errors.Is(err, ErrFailed) || took < timeoutMS*time.Millisecond {
			t.Fatalf("call %d: err %v after %s, want ErrFailed after the timeout", i+1, err, took)
		}
	}
	if n := hook.hits.Load(); n != breakerThreshold {
		t.Fatalf("the hook got %d calls, want %d", n, breakerThreshold)
	}
	if g := breakerGauge(t, BeforeTokenHook, closed.ID); g != breakerOpen {
		t.Fatalf("breaker state %v, want open", g)
	}

	// With fail_closed, the call gives ErrFailed immediately.
	_, took, err := beforeToken(c, closed)
	if !errors.Is(err, ErrFailed) || took >= timeoutMS*time.Millisecond/2 {
		t.Fatalf("open, fail_closed: err %v after %s, want ErrFailed immediately", err, took)
	}
	// With fail_open, the operation continues immediately, without the claims of the
	// hook.
	open := tokenTenant(closed.ID, hook.URL, "fail_open", timeoutMS)
	res, took, err := beforeToken(c, open)
	if err != nil || res.AccessTokenClaims != nil || took >= timeoutMS*time.Millisecond/2 {
		t.Fatalf("open, fail_open: res %v err %v after %s, want no error immediately", res, err, took)
	}
	if n := hook.hits.Load(); n != breakerThreshold {
		t.Fatalf("the open breaker called the hook: %d calls", n)
	}

	// The hook operates again. The breaker stays open for breakerOpenTime.
	hook.mode.Store("allow")
	clk.advance(breakerOpenTime - time.Second)
	if _, _, err := beforeToken(c, closed); !errors.Is(err, ErrFailed) || hook.hits.Load() != breakerThreshold {
		t.Fatalf("before the end of the open time: err %v, %d calls", err, hook.hits.Load())
	}
	clk.advance(time.Second)
	res, _, err = beforeToken(c, closed)
	if err != nil || res.AccessTokenClaims["tier"] != "gold" || hook.hits.Load() != breakerThreshold+1 {
		t.Fatalf("trial call: res %v err %v, %d calls", res, err, hook.hits.Load())
	}
	if g := breakerGauge(t, BeforeTokenHook, closed.ID); g != breakerClosed {
		t.Fatalf("breaker state %v after a successful trial call, want closed", g)
	}
	for range 3 {
		if _, _, err := beforeToken(c, closed); err != nil {
			t.Fatal(err)
		}
	}
	if n := hook.hits.Load(); n != breakerThreshold+4 {
		t.Fatalf("the closed breaker did not let each call through: %d calls", n)
	}
}

// A trial call with a failure opens the breaker again for breakerOpenTime.
func TestBreakerTrialFailureOpensAgain(t *testing.T) {
	c, clk := newTestClient()
	hook := newTestHook(t, "{}")
	tn := tokenTenant("ten_breaker_trial", hook.URL, "fail_closed", 1000)
	for range breakerThreshold {
		_, _, _ = beforeToken(c, tn)
	}
	clk.advance(breakerOpenTime)
	if _, _, err := beforeToken(c, tn); !errors.Is(err, ErrFailed) || hook.hits.Load() != breakerThreshold+1 {
		t.Fatalf("trial call: err %v, %d calls", err, hook.hits.Load())
	}
	if g := breakerGauge(t, BeforeTokenHook, tn.ID); g != breakerOpen {
		t.Fatalf("breaker state %v after a failed trial call, want open", g)
	}
	clk.advance(breakerOpenTime - time.Second)
	if _, _, _ = beforeToken(c, tn); hook.hits.Load() != breakerThreshold+1 {
		t.Fatalf("the breaker did not stay open: %d calls", hook.hits.Load())
	}
}

// The half-open breaker lets one trial call through. Other calls do not wait for it.
func TestBreakerOneTrialCall(t *testing.T) {
	c, clk := newTestClient()
	hook := newTestHook(t, "slow")
	tn := tokenTenant("ten_breaker_one_trial", hook.URL, "fail_closed", 100)
	for range breakerThreshold {
		_, _, _ = beforeToken(c, tn)
	}
	hook.mode.Store("wait")
	clk.advance(breakerOpenTime)
	trial := make(chan error)
	go func() {
		_, _, err := beforeToken(c, tokenTenant(tn.ID, hook.URL, "fail_closed", 5000))
		trial <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for hook.hits.Load() != breakerThreshold+1 {
		if time.Now().After(deadline) {
			t.Fatal("the trial call did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if g := breakerGauge(t, BeforeTokenHook, tn.ID); g != breakerHalfOpen {
		t.Fatalf("breaker state %v during the trial call, want half-open", g)
	}
	if _, took, err := beforeToken(c, tn); !errors.Is(err, ErrFailed) || took > time.Second {
		t.Fatalf("a second call during the trial call: err %v after %s", err, took)
	}
	close(hook.release)
	if err := <-trial; err != nil {
		t.Fatalf("trial call: %v", err)
	}
	if n := hook.hits.Load(); n != breakerThreshold+1 {
		t.Fatalf("the half-open breaker let %d trial calls through, want 1", n-breakerThreshold)
	}
	if g := breakerGauge(t, BeforeTokenHook, tn.ID); g != breakerClosed {
		t.Fatalf("breaker state %v, want closed", g)
	}
}

// Each kind of failure counts for the breaker:
//   - A timeout or a transport error
//   - A status other than 200
//   - A request that OathID cannot sign
//   - A body that is not valid JSON, or that does not agree with the schema of the hook
func TestBreakerCountsEachFailureKind(t *testing.T) {
	cases := []struct {
		name, mode, secret, url string
	}{
		{name: "timeout", mode: "slow"},
		{name: "transport error", url: "http://127.0.0.1:1/none"},
		{name: "status 500", mode: "status"},
		{name: "status 401 for the signature", mode: "status401"},
		{name: "secret that cannot sign", mode: "allow", secret: "whsec_not base64!"},
		{name: "body that is not JSON", mode: `{"action":`},
		{name: "result without action", mode: `{}`},
		{name: "result with an unknown action", mode: `{"action":"maybe"}`},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newTestClient()
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				switch tc.mode {
				case "slow":
					select {
					case <-r.Context().Done():
					case <-time.After(5 * time.Second):
					}
				case "status":
					w.WriteHeader(http.StatusInternalServerError)
				case "status401":
					w.WriteHeader(http.StatusUnauthorized)
				case "allow":
					_, _ = w.Write([]byte(`{"action":"allow"}`))
				default:
					_, _ = w.Write([]byte(tc.mode))
				}
			}))
			defer srv.Close()
			url := tc.url
			if url == "" {
				url = srv.URL
			}
			tn := tokenTenant("ten_breaker_kind_"+string(rune('a'+i)), url, "fail_closed", 100)
			tn.Settings.Hooks.BeforeToken.Secret = tc.secret
			for range breakerThreshold {
				if _, _, err := beforeToken(c, tn); !errors.Is(err, ErrFailed) {
					t.Fatalf("err %v, want ErrFailed", err)
				}
			}
			if g := breakerGauge(t, BeforeTokenHook, tn.ID); g != breakerOpen {
				t.Fatalf("breaker state %v, want open", g)
			}
			before := hits.Load()
			if _, _, err := beforeToken(c, tn); !errors.Is(err, ErrFailed) || hits.Load() != before {
				t.Fatalf("open breaker: err %v, %d calls before, %d after", err, before, hits.Load())
			}
		})
	}
}

// Attack: a client closes its connection during each hook call, to open the breaker
// of a fail_open hook. Then the hook gets no call. Refusal: a call that the caller
// stops does not count, and the breaker stays closed.
func TestBreakerIgnoresAbandonedCalls(t *testing.T) {
	c, _ := newTestClient()
	hook := newTestHook(t, "slow")
	tn := tokenTenant("ten_breaker_abandoned", hook.URL, "fail_open", 5000)
	for range breakerThreshold + 2 {
		ctx, cancel := context.WithCancel(context.Background())
		stop := time.AfterFunc(20*time.Millisecond, cancel)
		_, _ = c.BeforeToken(ctx, tn, TokenRequest{GrantType: "client_credentials"})
		stop.Stop()
		cancel()
	}
	if g := breakerGauge(t, BeforeTokenHook, tn.ID); g != breakerClosed {
		t.Fatalf("breaker state %v after abandoned calls, want closed", g)
	}
	hook.mode.Store("deny")
	before := hook.hits.Load()
	_, _, err := beforeToken(c, tn)
	var denied *ErrDenied
	if !errors.As(err, &denied) || hook.hits.Load() != before+1 {
		t.Fatalf("the hook did not decide: err %v", err)
	}
}

// When the deadline of the caller ends before the response, the hook is too slow for
// the caller. That counts as a failure, also if the timeout of the hook is longer.
func TestBreakerCountsTheDeadlineOfTheCaller(t *testing.T) {
	c, _ := newTestClient()
	hook := newTestHook(t, "slow")
	tn := tokenTenant("ten_breaker_deadline", hook.URL, "fail_closed", 5000)
	for range breakerThreshold {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_, _ = c.BeforeToken(ctx, tn, TokenRequest{GrantType: "client_credentials"})
		cancel()
	}
	if g := breakerGauge(t, BeforeTokenHook, tn.ID); g != breakerOpen {
		t.Fatalf("breaker state %v, want open", g)
	}
}

// The result of a call that started before the breaker opened does not change the
// state of the breaker. Only the trial call closes an open breaker.
func TestBreakerIgnoresLateResults(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)}
	bs := newBreakers(clk.now)
	const tid, hook = "ten_breaker_late", BeforeTokenHook
	state := func() int {
		bs.mu.Lock()
		defer bs.mu.Unlock()
		return bs.m[breakerKey{tenantID: tid, hook: hook}].state
	}
	// breakerThreshold+2 calls start in the closed state.
	for range breakerThreshold + 2 {
		if ok, trial := bs.allow(tid, hook); !ok || trial {
			t.Fatal("the closed breaker refused a call")
		}
	}
	for range breakerThreshold {
		bs.done(tid, hook, false, callFailed)
	}
	if state() != breakerOpen {
		t.Fatalf("state %d, want open", state())
	}
	bs.done(tid, hook, false, callSucceeded)
	if state() != breakerOpen {
		t.Fatalf("a late success changed the open breaker to %d", state())
	}
	clk.advance(breakerOpenTime)
	ok, trial := bs.allow(tid, hook)
	if !ok || !trial || state() != breakerHalfOpen {
		t.Fatalf("no trial call: ok %v trial %v state %d", ok, trial, state())
	}
	bs.done(tid, hook, false, callFailed)
	if state() != breakerHalfOpen {
		t.Fatalf("a late failure changed the half-open breaker to %d", state())
	}
	bs.done(tid, hook, true, callSucceeded)
	if state() != breakerClosed {
		t.Fatalf("the trial success did not close the breaker: %d", state())
	}
}

// A deny is a decision of the hook, not a failure.
func TestBreakerDenyIsNotAFailure(t *testing.T) {
	c, _ := newTestClient()
	hook := newTestHook(t, "deny")
	tn := tokenTenant("ten_breaker_deny", hook.URL, "fail_closed", 1000)
	for range breakerThreshold + 2 {
		var denied *ErrDenied
		if _, _, err := beforeToken(c, tn); !errors.As(err, &denied) {
			t.Fatalf("err %v, want ErrDenied", err)
		}
	}
	if n := hook.hits.Load(); n != breakerThreshold+2 {
		t.Fatalf("the hook got %d calls, want %d", n, breakerThreshold+2)
	}
}

// Each tenant and each hook has its own breaker.
func TestBreakerForEachTenantAndHook(t *testing.T) {
	c, _ := newTestClient()
	bad := newTestHook(t, "{}")
	good := newTestHook(t, `{"action":"allow"}`)
	a := tokenTenant("ten_breaker_a", bad.URL, "fail_closed", 1000)
	a.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: good.URL, TimeoutMS: 1000}
	for range breakerThreshold {
		_, _, _ = beforeToken(c, a)
	}
	if g := breakerGauge(t, BeforeTokenHook, a.ID); g != breakerOpen {
		t.Fatalf("breaker state %v, want open", g)
	}
	if _, err := c.BeforeRegistration(context.Background(), a, "sch_default", []byte(`{"email":"ada@example.com"}`), Context{}); err != nil {
		t.Fatalf("before_registration of the same tenant: %v", err)
	}
	b := tokenTenant("ten_breaker_b", good.URL, "fail_closed", 1000)
	if _, _, err := beforeToken(c, b); err != nil {
		t.Fatalf("before_token of a different tenant: %v", err)
	}
	if n := good.hits.Load(); n != 2 {
		t.Fatalf("the good hook got %d calls, want 2", n)
	}
}

// The breaker of after_registration also opens. OathID does not wait for that hook.
func TestBreakerAfterRegistration(t *testing.T) {
	c, _ := newTestClient()
	var hits atomic.Int32
	done := make(chan struct{}, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		done <- struct{}{}
	}))
	defer srv.Close()
	tn := &store.Tenant{ID: "ten_breaker_after", Settings: store.TenantSettings{Hooks: store.HookSettings{
		AfterRegistration: &store.HookConfig{URL: srv.URL, TimeoutMS: 1000},
	}}}
	for range breakerThreshold {
		c.AfterRegistration(tn, "idn_1", []byte(`{}`), Context{})
		<-done
	}
	// The breaker records the failure after the response: wait for the state.
	deadline := time.Now().Add(5 * time.Second)
	for breakerGauge(t, AfterRegistrationHook, tn.ID) != breakerOpen {
		if time.Now().After(deadline) {
			t.Fatal("the breaker did not open")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := c.call(context.Background(), tn, AfterRegistrationHook, tn.Settings.Hooks.AfterRegistration, map[string]any{}, nil, nil); !errors.Is(err, errOpen) {
		t.Fatalf("err %v, want errOpen", err)
	}
	if n := hits.Load(); n != breakerThreshold {
		t.Fatalf("the hook got %d calls, want %d", n, breakerThreshold)
	}
}
