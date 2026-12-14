package httpx

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// fakeClock is a clock that a test moves.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time                    { return c.t }
func (c *fakeClock) add(d time.Duration)               { c.t = c.t.Add(d) }
func newFakeClock() *fakeClock                         { return &fakeClock{t: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)} }
func keyHeader(r *http.Request) string                 { return r.Header.Get("X-Key") }
func okHandler(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

func limited(t *testing.T, quota, window int, clock *fakeClock, h http.HandlerFunc) http.Handler {
	t.Helper()
	l := NewRateLimiter("test", quota, window)
	if l == nil {
		t.Fatal("no limiter")
	}
	l.now = clock.now
	return l.Middleware(keyHeader, nil)(h)
}

func send(h http.Handler, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	if key != "" {
		req.Header.Set("X-Key", key)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRateLimitUpToTheQuota(t *testing.T) {
	clock := newFakeClock()
	h := limited(t, 3, 60, clock, okHandler)
	for i, want := range []int{2, 1, 0} {
		rec := send(h, "k1")
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: status %d", i+1, rec.Code)
		}
		if got := rec.Header().Get(HeaderRateLimitPolicy); got != `"test";q=3;w=60` {
			t.Fatalf("request %d: RateLimit-Policy %q", i+1, got)
		}
		if got, exp := rec.Header().Get(HeaderRateLimit), fmt.Sprintf(`"test";a=%d;w=%d`, want, 60-i*10); got != exp {
			t.Fatalf("request %d: RateLimit %q, want %q", i+1, got, exp)
		}
		clock.add(10 * time.Second)
	}
	// 30 seconds after the first request: 30 seconds stay in the window.
	rec := send(h, "k1")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the quota: status %d", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != "30" {
		t.Fatalf("Retry-After %q", got)
	}
	if got := rec.Header().Get(HeaderRateLimit); got != `"test";a=0;w=30` {
		t.Fatalf("RateLimit %q", got)
	}
	if got := rec.Header().Get(HeaderRateLimitPolicy); got != `"test";q=3;w=60` {
		t.Fatalf("RateLimit-Policy %q", got)
	}
	var p Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || p.Code != "rate_limited" || p.Status != 429 {
		t.Fatalf("problem %+v %v", p, err)
	}

	// A different key has its own quota.
	if rec := send(h, "k2"); rec.Code != http.StatusOK || rec.Header().Get(HeaderRateLimit) != `"test";a=2;w=60` {
		t.Fatalf("other key: status %d RateLimit %q", rec.Code, rec.Header().Get(HeaderRateLimit))
	}

	// At the end of the window, the quota is full again.
	clock.add(30 * time.Second)
	if rec := send(h, "k1"); rec.Code != http.StatusOK || rec.Header().Get(HeaderRateLimit) != `"test";a=2;w=60` {
		t.Fatalf("new window: status %d RateLimit %q", rec.Code, rec.Header().Get(HeaderRateLimit))
	}
}

func TestRateLimitWindowRoundsUp(t *testing.T) {
	clock := newFakeClock()
	h := limited(t, 5, 60, clock, okHandler)
	send(h, "k")
	clock.add(59*time.Second + 500*time.Millisecond)
	if got := send(h, "k").Header().Get(HeaderRateLimit); got != `"test";a=3;w=1` {
		t.Fatalf("RateLimit %q", got)
	}
}

func TestRateLimitGenerations(t *testing.T) {
	clock := newFakeClock()
	l := NewRateLimiter("test", 2, 60)
	l.now = clock.now
	h := l.Middleware(keyHeader, nil)(http.HandlerFunc(okHandler))
	send(h, "old")
	clock.add(30 * time.Second)
	send(h, "mid")
	send(h, "mid")
	// The next rotation moves "mid" to prev, but its window has not ended: it keeps
	// its count.
	clock.add(40 * time.Second)
	if got := send(h, "mid"); got.Code != http.StatusTooManyRequests {
		t.Fatalf("mid: status %d RateLimit %q", got.Code, got.Header().Get(HeaderRateLimit))
	}
	clock.add(130 * time.Second)
	send(h, "new")
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.prev["old"]; ok {
		t.Fatal("an ended window stays in memory")
	}
	if _, ok := l.cur["old"]; ok {
		t.Fatal("an ended window stays in memory")
	}
}

// TestRateLimitFullSharesOneQuota makes sure that a flood of new keys cannot get
// requests without a limit. When cur is full, the new keys share one quota.
func TestRateLimitFullSharesOneQuota(t *testing.T) {
	clock := newFakeClock()
	l := NewRateLimiter("test", 2, 60)
	l.now = clock.now
	l.maxKeys = 2
	h := l.Middleware(keyHeader, nil)(http.HandlerFunc(okHandler))
	send(h, "a")
	send(h, "b")
	if rec := send(h, "c"); rec.Code != http.StatusOK || rec.Header().Get(HeaderRateLimit) != `"test";a=1;w=60` {
		t.Fatalf("new key in a full limiter: status %d RateLimit %q", rec.Code, rec.Header().Get(HeaderRateLimit))
	}
	if rec := send(h, "d"); rec.Code != http.StatusOK || rec.Header().Get(HeaderRateLimit) != `"test";a=0;w=60` {
		t.Fatalf("second new key: status %d RateLimit %q", rec.Code, rec.Header().Get(HeaderRateLimit))
	}
	if rec := send(h, "e"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third new key: status %d, want 429 from the shared quota", rec.Code)
	}
	// A known key keeps its own quota.
	if rec := send(h, "a"); rec.Code != http.StatusOK || rec.Header().Get(HeaderRateLimit) != `"test";a=0;w=60` {
		t.Fatalf("known key: status %d RateLimit %q", rec.Code, rec.Header().Get(HeaderRateLimit))
	}
	l.mu.Lock()
	n := len(l.cur)
	l.mu.Unlock()
	if n != 2 {
		t.Fatalf("cur has %d keys, want 2", n)
	}
	// After the rotation, a new key gets its own window again.
	clock.add(60 * time.Second)
	if rec := send(h, "e"); rec.Code != http.StatusOK || rec.Header().Get(HeaderRateLimit) != `"test";a=1;w=60` {
		t.Fatalf("new window: status %d RateLimit %q", rec.Code, rec.Header().Get(HeaderRateLimit))
	}
}

// TestRateLimitMemoryBound makes sure that a key in prev does not go back into cur.
// Thus cur never has more than maxKeys keys.
func TestRateLimitMemoryBound(t *testing.T) {
	clock := newFakeClock()
	l := NewRateLimiter("test", 5, 60)
	l.now = clock.now
	l.maxKeys = 2
	h := l.Middleware(keyHeader, nil)(http.HandlerFunc(okHandler))
	send(h, "a")
	clock.add(50 * time.Second)
	send(h, "b")
	// The rotation moves a and b to prev. The window of b has not ended.
	clock.add(10 * time.Second)
	send(h, "c")
	send(h, "d")
	if rec := send(h, "b"); rec.Header().Get(HeaderRateLimit) != `"test";a=3;w=50` {
		t.Fatalf("b: RateLimit %q, want its window from prev", rec.Header().Get(HeaderRateLimit))
	}
	l.mu.Lock()
	n := len(l.cur)
	l.mu.Unlock()
	if n > 2 {
		t.Fatalf("cur has %d keys, more than maxKeys", n)
	}
}

func TestRateLimitOff(t *testing.T) {
	for _, c := range [][2]int{{0, 60}, {-1, 60}, {10, 0}} {
		if l := NewRateLimiter("test", c[0], c[1]); l != nil {
			t.Fatalf("quota %d window %d: a limiter", c[0], c[1])
		}
	}
	var l *RateLimiter
	h := l.Middleware(keyHeader, nil)(http.HandlerFunc(okHandler))
	for i := 0; i < 5; i++ {
		if rec := send(h, "k"); rec.Code != http.StatusOK || rec.Header().Get(HeaderRateLimit) != "" {
			t.Fatalf("no limit: status %d RateLimit %q", rec.Code, rec.Header().Get(HeaderRateLimit))
		}
	}
}

func TestRateLimitEmptyKey(t *testing.T) {
	h := limited(t, 1, 60, newFakeClock(), okHandler)
	for i := 0; i < 3; i++ {
		if rec := send(h, ""); rec.Code != http.StatusOK || rec.Header().Get(HeaderRateLimit) != "" {
			t.Fatalf("empty key: status %d RateLimit %q", rec.Code, rec.Header().Get(HeaderRateLimit))
		}
	}
}

func TestRateLimitNoFieldsOnRedirection(t *testing.T) {
	h := limited(t, 5, 60, newFakeClock(), func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	})
	rec := send(h, "k")
	if rec.Code != http.StatusNotModified || rec.Header().Get(HeaderRateLimit) != "" || rec.Header().Get(HeaderRateLimitPolicy) != "" {
		t.Fatalf("304: RateLimit %q RateLimit-Policy %q", rec.Header().Get(HeaderRateLimit), rec.Header().Get(HeaderRateLimitPolicy))
	}
}

// TestRateLimitIgnoresHandlerRefusals shows that a refusal of the handler (here a
// 429 such as a block of the risk engine) does not change the fields.
func TestRateLimitIgnoresHandlerRefusals(t *testing.T) {
	h := limited(t, 10, 60, newFakeClock(), func(w http.ResponseWriter, r *http.Request) {
		WriteProblem(w, r, &Error{Code: ErrRateLimited, RetryAfter: 900})
	})
	for _, want := range []string{`"test";a=9;w=60`, `"test";a=8;w=60`} {
		rec := send(h, "k")
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "900" {
			t.Fatalf("status %d Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
		}
		if got := rec.Header().Get(HeaderRateLimit); got != want {
			t.Fatalf("RateLimit %q, want %q", got, want)
		}
		if got := rec.Header().Get(HeaderRateLimitPolicy); got != `"test";q=10;w=60` {
			t.Fatalf("RateLimit-Policy %q", got)
		}
	}
}

func TestClientNetwork(t *testing.T) {
	for _, c := range []struct{ remote, want string }{
		{"203.0.113.7:4000", "203.0.113.7"},
		{"[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:4000", "2001:db8:1:2::/64"},
		{"[2001:db8:1:2::1]:4000", "2001:db8:1:2::/64"},
		{"[2001:db8:1:3::1]:4000", "2001:db8:1:3::/64"},
		{"[::ffff:203.0.113.7]:4000", "203.0.113.7"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = c.remote
		if got := ClientNetwork(req); got != c.want {
			t.Errorf("%s: %s, want %s", c.remote, got, c.want)
		}
	}
}
