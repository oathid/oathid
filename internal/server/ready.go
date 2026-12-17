package server

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"go.opentelemetry.io/otel"

	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
)

// readyTracerName is the name of the tracer of the readiness check.
const readyTracerName = "github.com/oathid/oathid/internal/server"

// The limits of the readiness endpoint.
const (
	// readyTTL is the time that a readiness result stays valid, from the start of its
	// check. The requests in this time get the same result, without a query.
	readyTTL = 2 * time.Second
	// readyWait is the maximum time that a request waits for a check.
	readyWait = 2 * time.Second
	// readyCheckTimeout is the time limit of one check. It is shorter than readyWait.
	// Thus a request that waits from the start of a check gets its result.
	readyCheckTimeout = 1500 * time.Millisecond
	// readyCheckGrace is the time after readyCheckTimeout before load stops the wait
	// for the check. A check that obeys its context ends in this time, and gives its
	// own result.
	readyCheckGrace = 100 * time.Millisecond
)

// The values of a check in the response.
const (
	checkOK          = "ok"
	checkUnavailable = "unavailable"
	checkPending     = "pending"
	checkUnknown     = "unknown"
)

// The items of the check, in their sequence.
const (
	itemDatabase   = "database"
	itemMigrations = "migrations"
	itemKeys       = "keys"
)

// readyTimeouts counts the checks that did not end at their time limit.
var readyTimeouts = promauto.NewCounter(prometheus.CounterOpts{
	Name: "oathid_ready_check_timeouts_total",
	Help: "The number of readiness checks that did not end at their time limit.",
})

// readyResult is the result of one readiness check: the HTTP status and the checks.
// The checks always have the members database, migrations and keys. A result does
// not change after it is made: result gives a copy of the checks to each request.
type readyResult struct {
	status int
	checks map[string]string
}

// newResult returns a result with the status 503 and each check unknown.
func newResult() readyResult {
	return readyResult{status: http.StatusServiceUnavailable,
		checks: map[string]string{itemDatabase: checkUnknown, itemMigrations: checkUnknown, itemKeys: checkUnknown}}
}

// copied returns the result with a copy of its checks.
func (r readyResult) copied() readyResult {
	return readyResult{status: r.status, checks: maps.Clone(r.checks)}
}

// readiness gives the result of the readiness endpoint to all requests of the two
// listeners. The cost of a request does not depend on the number of requests or on
// the data:
//
//   - A result stays valid for ttl from the start of its check. A request in this
//     time gets it, without a query.
//   - After ttl, one check runs at a time (a single load). The other requests wait for
//     that check. A request waits for a maximum of wait, or until its context ends.
//     Then it gets a result with each check unknown and the status 503.
//   - The check has its own time limit (checkTimeout), and it does not use the
//     context of a request. Thus the end of a request does not stop the check of the
//     other requests.
//   - A check can continue after its time limit (checkTimeout) and the grace. At that
//     time, the result has the status 503, and the current item is unavailable. The
//     check stays marked as running, thus no second check starts. In this time, each
//     request gets that result immediately. When the check ends, the next request
//     after ttl starts a new check.
//   - A result with the status 503 also stays valid for ttl. Thus a database failure
//     does not get more checks.
type readiness struct {
	// check examines the items. It calls step with the name of each item before it
	// examines the item.
	check        func(ctx context.Context, step func(item string)) readyResult
	ttl          time.Duration
	wait         time.Duration
	checkTimeout time.Duration
	grace        time.Duration
	now          func() time.Time

	mu    sync.Mutex
	last  readyResult
	at    time.Time
	valid bool
	// loading is the channel of the running check. load closes it when the result is
	// available, and sets loading to nil when the check ends. Thus a check that
	// continues after its time limit keeps a closed channel. A request then gets the
	// last result immediately, and no second check starts.
	loading chan struct{}
}

// newReadiness returns the readiness of the store s and the keys km.
func newReadiness(s *store.Store, km *keys.Manager) (*readiness, error) {
	latest := store.LatestMigration()
	if latest == "" {
		return nil, errors.New("readiness: the release has no migration file")
	}
	return &readiness{
		ttl: readyTTL, wait: readyWait, checkTimeout: readyCheckTimeout, grace: readyCheckGrace, now: time.Now,
		check: func(ctx context.Context, step func(string)) readyResult { return checkReady(ctx, s, km, latest, step) },
	}, nil
}

// checkReady examines the process with one query. The query and the result do not
// depend on the data:
//
//   - database and migrations: PostgreSQL answers, and schema_migrations has the
//     last migration of this release.
//   - keys: each key driver of the process started, and no start runs for too long
//     (keys.Manager.ReadyError). The manager keeps this state: the check makes no
//     query and no call of a driver. An error of a driver for the key of one tenant
//     does not count. CheckMasterKey makes sure of the master key at the start.
func checkReady(ctx context.Context, s *store.Store, km *keys.Manager, latest string, step func(string)) readyResult {
	res := newResult()
	step(itemDatabase)
	applied, err := s.Q().MigrationApplied(ctx, latest)
	if err != nil {
		slog.WarnContext(ctx, "readiness: the database is not available", "err", err)
		res.checks[itemDatabase] = checkUnavailable
		return res
	}
	res.checks[itemDatabase] = checkOK
	if !applied {
		res.checks[itemMigrations] = checkPending
		return res
	}
	res.checks[itemMigrations] = checkOK
	step(itemKeys)
	if err := km.ReadyError(); err != nil {
		slog.WarnContext(ctx, "readiness: the key drivers do not operate", "err", err)
		res.checks[itemKeys] = checkUnavailable
		return res
	}
	res.checks[itemKeys] = checkOK
	res.status = http.StatusOK
	return res
}

// result returns a valid result, or the result of the next check. It waits for a
// maximum of wait, or until ctx ends.
func (r *readiness) result(ctx context.Context) readyResult {
	r.mu.Lock()
	if r.valid && r.now().Sub(r.at) < r.ttl {
		res := r.last.copied()
		r.mu.Unlock()
		return res
	}
	if r.loading == nil {
		r.loading = make(chan struct{})
		go r.load(r.loading, r.now())
	}
	done := r.loading
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, r.wait)
	defer cancel()
	select {
	case <-done:
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.last.copied()
	case <-ctx.Done():
		return newResult()
	}
}

// load runs one check with its own time limit, keeps the result with the start time
// of the check, and closes done. A panic of the check gives a result with each check
// unknown and the status 503. A check can continue after its time limit and the
// grace. Then load keeps a result with the current item of the check unavailable,
// and closes done. It waits for the end of the check before the next check can start.
func (r *readiness) load(done chan struct{}, start time.Time) {
	var current atomic.Value
	results := make(chan readyResult, 1)
	go func() {
		res := newResult()
		defer func() {
			if p := recover(); p != nil {
				slog.Error("readiness: the check stopped", "panic", p)
			}
			results <- res
		}()
		ctx, cancel := context.WithTimeout(context.Background(), r.checkTimeout)
		defer cancel()
		// A span of its own: the queries of the check are in its trace.
		ctx, span := otel.Tracer(readyTracerName).Start(ctx, "health.ready")
		defer span.End()
		res = r.check(ctx, func(item string) { current.Store(item) })
	}()
	limit := time.NewTimer(r.checkTimeout + r.grace)
	defer limit.Stop()
	select {
	case res := <-results:
		r.mu.Lock()
		r.last, r.at, r.valid, r.loading = res, start, true, nil
		r.mu.Unlock()
		close(done)
	case <-limit.C:
		res := newResult()
		item, _ := current.Load().(string)
		if item != "" {
			res.checks[item] = checkUnavailable
		}
		slog.Warn("readiness: the check did not end at its time limit", "item", item, "limit", r.checkTimeout)
		readyTimeouts.Inc()
		r.mu.Lock()
		r.last, r.at, r.valid = res, start, true
		r.mu.Unlock()
		close(done)
		<-results
		r.mu.Lock()
		r.loading = nil
		r.mu.Unlock()
	}
}
