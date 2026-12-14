package httpx

import (
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// The header fields of the IETF draft "RateLimit header fields for HTTP"
// (draft-ietf-httpapi-ratelimit-headers-12).
const (
	HeaderRateLimit       = "RateLimit"
	HeaderRateLimitPolicy = "RateLimit-Policy"
)

// maxRateKeys is the maximum number of new keys that a RateLimiter keeps in one
// generation. This limits the memory if many clients send requests in one window.
const maxRateKeys = 100_000

// RateLimiter is a rate limit with the "fixed window" method: a quota of requests in
// a window for each key. The window of a key starts with its first request. The
// quota and the window do not change at runtime. The counters are in the
// memory of the process. Thus, each process of a deployment has its own counters.
// A nil RateLimiter applies no limit.
type RateLimiter struct {
	name    string
	quota   int
	window  time.Duration
	policy  string
	maxKeys int
	now     func() time.Time

	mu sync.Mutex
	// cur and prev are two generations of windows. At each rotation, prev gets the
	// windows of cur, and the limiter removes the earlier windows of prev, because
	// all of them ended.
	cur, prev map[string]*rateWindow
	rotated   time.Time
	// overflow is the shared window of the new keys when cur is full.
	overflow *rateWindow
	warned   bool
}

type rateWindow struct {
	start time.Time
	n     int
}

// NewRateLimiter returns a limiter with the policy name, the quota (the number of
// requests in one window) and the window in seconds. The name must be a short ASCII
// token, because it goes into the header fields. If the quota or the window is 0 or
// less, NewRateLimiter returns nil: no limit.
func NewRateLimiter(name string, quota, windowSeconds int) *RateLimiter {
	if quota <= 0 || windowSeconds <= 0 {
		return nil
	}
	return &RateLimiter{
		name:    name,
		quota:   quota,
		window:  time.Duration(windowSeconds) * time.Second,
		policy:  `"` + name + `";q=` + strconv.Itoa(quota) + ";w=" + strconv.Itoa(windowSeconds),
		maxKeys: maxRateKeys,
		now:     time.Now,
		cur:     map[string]*rateWindow{},
	}
}

// Policy returns the value of the RateLimit-Policy field, for example
// `"flow";q=300;w=60`.
func (l *RateLimiter) Policy() string { return l.policy }

// rateState is the result of one count.
type rateState struct {
	// allowed is false if the request is over the quota.
	allowed bool
	// available is the quota that stays in the window after the request.
	available int
	// reset is the number of seconds to the end of the window, 1 or more.
	reset int
}

// take counts one request for the key. A request over the quota does not change the
// counter. If cur has maxKeys keys, all new keys share one window (overflow) until
// the next rotation. Thus a flood of new keys cannot get requests without a limit,
// and the keys that the limiter knows keep their quota.
func (l *RateLimiter) take(key string) rateState {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.rotated) >= l.window {
		// Each window in prev started before the last rotation, thus one window or
		// more before this time: all of them ended.
		l.prev, l.cur, l.rotated, l.warned = l.cur, map[string]*rateWindow{}, now, false
	}
	w, inCur := l.cur[key]
	if !inCur {
		// A window in prev ends before the next rotation, thus it stays in prev.
		w = l.prev[key]
	}
	if w != nil && !now.Before(w.start.Add(l.window)) {
		delete(l.cur, key)
		delete(l.prev, key)
		w = nil
	}
	if w == nil {
		if len(l.cur) < l.maxKeys {
			w = &rateWindow{start: now}
			l.cur[key] = w
		} else {
			if !l.warned {
				l.warned = true
				slog.Warn("the rate limiter is full: new clients share one quota until the next window", "policy", l.name)
			}
			if l.overflow == nil || !now.Before(l.overflow.start.Add(l.window)) {
				l.overflow = &rateWindow{start: now}
			}
			w = l.overflow
		}
	}
	reset := int(math.Ceil(w.start.Add(l.window).Sub(now).Seconds()))
	if reset < 1 {
		reset = 1
	}
	if w.n >= l.quota {
		return rateState{reset: reset}
	}
	w.n++
	return rateState{allowed: true, available: l.quota - w.n, reset: reset}
}

// Refusal writes the response to a request over the quota. The Retry-After header
// and the RateLimit fields are set before the call.
type Refusal func(w http.ResponseWriter, r *http.Request)

// Middleware returns a middleware that counts each request with the key that key
// returns. A request with an empty key has no limit. Each counted response has the
// RateLimit-Policy and RateLimit fields. A request over the quota gets Retry-After
// and a=0 in its RateLimit field. Then refuse writes the response. If refuse is nil,
// the response is the rate_limited problem.
//
// The fields have only this rate limit. Other checks of the handler, for example
// the risk engine, can also refuse a request. They do not change the fields.
func (l *RateLimiter) Middleware(key func(*http.Request) string, refuse Refusal) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if l == nil {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			k := key(r)
			if k == "" {
				next.ServeHTTP(w, r)
				return
			}
			st := l.take(k)
			h := w.Header()
			h.Set(HeaderRateLimitPolicy, l.policy)
			h.Set(HeaderRateLimit, `"`+l.name+`";a=`+strconv.Itoa(st.available)+";w="+strconv.Itoa(st.reset))
			if !st.allowed {
				h.Set("Retry-After", strconv.Itoa(st.reset))
				if refuse != nil {
					refuse(w, r)
				} else {
					WriteProblem(w, r, &Error{Code: ErrRateLimited, RetryAfter: st.reset})
				}
				return
			}
			next.ServeHTTP(&rateHeaderWriter{ResponseWriter: w}, r)
		})
	}
}

// rateHeaderWriter removes the RateLimit fields from a 3xx response. Section 5 of the
// draft tells a server not to send them in a redirection response.
type rateHeaderWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *rateHeaderWriter) WriteHeader(code int) {
	if !w.wrote && code >= 300 && code < 400 {
		w.Header().Del(HeaderRateLimit)
		w.Header().Del(HeaderRateLimitPolicy)
	}
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *rateHeaderWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

func (w *rateHeaderWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// ClientNetwork returns the client address for a rate limit: the IPv4 address, or
// the /64 prefix of an IPv6 address. One host can usually use all the addresses of
// its /64 network.
func ClientNetwork(r *http.Request) string {
	ip := ClientIP(r)
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}
