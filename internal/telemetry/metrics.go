// Package telemetry gives the metrics, the logs and the traces of OathID (record
// 0020). The counters are on the default Prometheus registry. The collectors that
// read the store go on the registry of the admin listener.
package telemetry

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/oathid/oathid/internal/store"
)

// The results of a flow step.
const (
	ResultOK      = "ok"
	ResultInvalid = "invalid"
	ResultBlocked = "blocked"
	ResultError   = "error"
)

// The labels that the counters know at the start. A series with a label value that
// is not in these lists appears after its first event.
var (
	riskActions = []string{"delay", "block"}
	riskCauses  = []string{
		"ip_velocity", "identifier_velocity", "ip_identifiers", "code_guessing", "identity_locked", "refresh_token_reuse", "authorization_code_reuse",
		"code_send_velocity",
	}
	tokenGrants = []string{"authorization_code", "refresh_token", "client_credentials"}
	outboxKinds = []string{store.OutboxWebhook, store.OutboxEmail, store.OutboxHook, store.OutboxSMS}
	// deviceResults are the results of a device cookie check.
	deviceResults = []string{"valid", "invalid", "revoked", "expired", "mismatch"}
)

var (
	flowSteps = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "oathid_flow_steps_total",
		Help: "The number of flow steps, by flow type, step and result (ok, invalid, blocked, error).",
	}, []string{"type", "step", "result"})
	riskDecisions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "oathid_risk_decisions_total",
		Help: "The number of risk decisions that are not allow, by action and cause code.",
	}, []string{"action", "cause"})
	tokensIssued = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "oathid_tokens_issued_total",
		Help: "The number of successful token responses, by grant type.",
	}, []string{"grant"})
	outboxFailures = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "oathid_outbox_failures_total",
		Help: "The number of failed outbox delivery attempts, by kind.",
	}, []string{"kind"})
	outboxDelivered = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "oathid_outbox_delivered_total",
		Help: "The number of delivered outbox entries, by kind.",
	}, []string{"kind"})
	deviceChecks = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "oathid_device_cookie_checks_total",
		Help: "The number of device cookies that a flow submit examined, by result (valid, invalid, revoked, expired, mismatch).",
	}, []string{"result"})
	forwardedIgnored = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "oathid_forwarded_header_ignored_total",
		Help: "The number of requests with X-Forwarded-For from a loopback, private or link-local peer that is not in OATHID_TRUSTED_PROXIES, by listener.",
	}, []string{"listener"})
	hookBreakers = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "oathid_hook_breaker_state",
		Help: "The state of the circuit breaker of each hook, by hook and tenant ID: 0 closed, 1 half-open, 2 open.",
	}, []string{"hook", "tenant"})
)

func init() {
	for _, a := range riskActions {
		for _, c := range riskCauses {
			riskDecisions.WithLabelValues(a, c)
		}
	}
	for _, g := range tokenGrants {
		tokensIssued.WithLabelValues(g)
	}
	for _, l := range []string{"public", "admin"} {
		forwardedIgnored.WithLabelValues(l)
	}
	for _, r := range deviceResults {
		deviceChecks.WithLabelValues(r)
	}
	for _, k := range outboxKinds {
		outboxFailures.WithLabelValues(k)
		outboxDelivered.WithLabelValues(k)
	}
}

// FlowStep counts one flow step. The result is ok, invalid, blocked or error. A
// series appears after its first step.
func FlowStep(flowType, step, result string) {
	switch result {
	case ResultOK, ResultInvalid, ResultBlocked, ResultError:
	default:
		result = ResultError
	}
	flowSteps.WithLabelValues(flowType, step, result).Inc()
}

// RiskDecision counts one risk decision: one increment for each cause code. A
// decision without a cause code counts with the cause "none".
func RiskDecision(action string, causes []string) {
	if len(causes) == 0 {
		riskDecisions.WithLabelValues(action, "none").Inc()
		return
	}
	for _, c := range causes {
		riskDecisions.WithLabelValues(action, c).Inc()
	}
}

// ForwardedIgnored counts one request whose X-Forwarded-For OathID ignored, because
// the peer is a loopback, private or link-local address that is not a trusted proxy.
// listener is "public" or "admin".
func ForwardedIgnored(listener string) { forwardedIgnored.WithLabelValues(listener).Inc() }

// DeviceCheck counts one device cookie that a flow submit examined. The result is
// valid, invalid, revoked, expired or mismatch. The metric has no device ID.
func DeviceCheck(result string) {
	if !slices.Contains(deviceResults, result) {
		result = "invalid"
	}
	deviceChecks.WithLabelValues(result).Inc()
}

// TokenIssued counts one successful token response of the grant type.
func TokenIssued(grant string) { tokensIssued.WithLabelValues(grant).Inc() }

// OutboxDelivered counts one delivered outbox entry of the kind.
func OutboxDelivered(kind string) { outboxDelivered.WithLabelValues(kind).Inc() }

// OutboxFailed counts one failed delivery attempt of the kind.
func OutboxFailed(kind string) { outboxFailures.WithLabelValues(kind).Inc() }

// HookBreaker sets the state of the circuit breaker of a hook for a tenant: 0
// closed, 1 half-open, 2 open. The labels are the hook name and the tenant ID only.
// A series appears after the first call of the hook in the process.
func HookBreaker(hook, tenantID string, state int) {
	hookBreakers.WithLabelValues(hook, tenantID).Set(float64(state))
}

// BuildInfo identifies the binary.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// NewRegistry returns a registry with the collectors that read the store: the
// pending outbox entries, the database pool and the build information.
func NewRegistry(s *store.Store, build func() BuildInfo) *prometheus.Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(&storeCollector{s: s, build: build})
	return reg
}

var (
	descPending = prometheus.NewDesc("oathid_outbox_pending",
		"The number of outbox entries that wait for delivery, by kind, over all tenants.", []string{"kind"}, nil)
	descAcquired = prometheus.NewDesc("oathid_db_pool_acquired_connections",
		"The number of connections that are in use now.", nil, nil)
	descIdle = prometheus.NewDesc("oathid_db_pool_idle_connections",
		"The number of idle connections in the pool.", nil, nil)
	descTotal = prometheus.NewDesc("oathid_db_pool_total_connections",
		"The number of connections in the pool.", nil, nil)
	descMax = prometheus.NewDesc("oathid_db_pool_max_connections",
		"The maximum size of the pool.", nil, nil)
	descWait = prometheus.NewDesc("oathid_db_pool_acquire_wait_seconds_total",
		"The total time that acquires waited because the pool was empty.", nil, nil)
	descBuild = prometheus.NewDesc("oathid_build_info",
		"The build information of the binary. The value is always 1.", []string{"version", "commit", "date"}, nil)
)

// pendingTimeout is the maximum time of the outbox query at scrape time.
const pendingTimeout = 2 * time.Second

type storeCollector struct {
	s     *store.Store
	build func() BuildInfo
}

func (c *storeCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{descPending, descAcquired, descIdle, descTotal, descMax, descWait, descBuild} {
		ch <- d
	}
}

func (c *storeCollector) Collect(ch chan<- prometheus.Metric) {
	b := c.build()
	ch <- prometheus.MustNewConstMetric(descBuild, prometheus.GaugeValue, 1, b.Version, b.Commit, b.Date)

	st := c.s.Pool().Stat()
	ch <- prometheus.MustNewConstMetric(descAcquired, prometheus.GaugeValue, float64(st.AcquiredConns()))
	ch <- prometheus.MustNewConstMetric(descIdle, prometheus.GaugeValue, float64(st.IdleConns()))
	ch <- prometheus.MustNewConstMetric(descTotal, prometheus.GaugeValue, float64(st.TotalConns()))
	ch <- prometheus.MustNewConstMetric(descMax, prometheus.GaugeValue, float64(st.MaxConns()))
	ch <- prometheus.MustNewConstMetric(descWait, prometheus.CounterValue, st.EmptyAcquireWaitTime().Seconds())

	ctx, cancel := context.WithTimeout(context.Background(), pendingTimeout)
	defer cancel()
	counts, err := c.s.Q().CountPendingOutboxByKind(ctx)
	if err != nil {
		// The gauge is not in this scrape. The other metrics stay.
		slog.Warn("metrics: count the pending outbox entries", "err", err)
		return
	}
	for _, k := range outboxKinds {
		ch <- prometheus.MustNewConstMetric(descPending, prometheus.GaugeValue, float64(counts[k]), k)
	}
	for k, n := range counts {
		if !known(k) {
			ch <- prometheus.MustNewConstMetric(descPending, prometheus.GaugeValue, float64(n), k)
		}
	}
}

func known(kind string) bool {
	for _, k := range outboxKinds {
		if k == kind {
			return true
		}
	}
	return false
}
