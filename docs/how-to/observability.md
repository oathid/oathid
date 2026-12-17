# Observe OathID with metrics, traces and logs

This guide starts the development stack with the observability tools: the
OpenTelemetry Collector, Prometheus and Jaeger. All three tools use the Apache
License 2.0. Then it shows the metrics, the traces, the alert rules and the logs of
OathID.

## Signals of the server

| Signal | Where | Contents |
|---|---|---|
| Metrics | `GET /metrics` on the admin listener (`:8081`) | Prometheus series with the prefix `oathid_`: requests, latency, errors, flow steps, risk decisions, tokens, outbox, hook circuit breakers, database pool, build information |
| Traces | OTLP over HTTP, if `OTEL_EXPORTER_OTLP_ENDPOINT` is set | A span for each HTTP request, database query, outbox delivery, hook call and webhook call |
| Logs | JSON on stderr | One line `"msg":"http request"` for each request, with the route, the status, the duration, the tenant, `trace_id` and `span_id` |

The server accepts the W3C `traceparent` header and returns it in each response.
Thus the `trace_id` in a log line agrees with the trace in Jaeger and with the
`trace_id` of an error response. The logs contain no email address, no token, no API
key, no secret and no code.

## 1. Start the stack with the observability profile

Do the steps of the [quickstart](quickstart.md) up to step 2, but use this command:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318 docker compose --profile observability up
```

For the development stack of the contributors, add `-f deploy/compose.yaml` and
`--build` to the command.

| Service | Function | URL |
|---|---|---|
| `otel-collector` | Gets the spans of oathid (OTLP over HTTP on port 4318) and sends them to Jaeger | Not published |
| `prometheus` | Scrapes `oathid:8081/metrics` each 15 seconds, and evaluates the alert rules | <http://localhost:9090> |
| `jaeger` | Keeps the traces and shows them | <http://localhost:16686> |

If `OTEL_EXPORTER_OTLP_ENDPOINT` is empty, oathid exports no spans. The metrics and
the logs do not change.

## 2. Make some traffic

Sign in one time through the sample app at <http://localhost:3001>. Each sign-in makes
requests to the Flow API, to the OAuth endpoints and to the userinfo endpoint.

## 3. Examine the signals

- **Metrics.** Open Prometheus at <http://localhost:9090>, and type this query:
  `sum by (route, status) (rate(oathid_http_requests_total[5m]))`.
- **Alert rules.** In Prometheus, open **Alerts**. The rules are in
  `deploy/observability/alerts.yml`. Each rule finds one problem:
  - oathid is down
  - a high 5xx ratio, or slow requests
  - a spike of risk blocks
  - an outbox backlog, or outbox failures
  - a full database pool
- **Hook circuit breakers.** `oathid_hook_breaker_state` gives the state of the
  circuit breaker of each hook, with the labels `hook` and `tenant` (the tenant ID).
  The values are 0 (closed), 1 (half-open) and 2 (open). After 5 failures in a row,
  the breaker opens. Then, for 30 seconds, OathID does not call the hook and applies
  the failure policy of the hook immediately. After this time, one trial call goes to
  the hook. A success closes the breaker. A failure opens it again. Each process of
  OathID has its own breakers. The metric has a series for a hook after the first
  call of the hook in the process. For a `fail_open` hook, 5 failures in a row thus
  skip the hook for each request for 30 seconds. A response with status 200 and the
  action `deny` that does not agree with the schema of the hook stops the operation.
  It is not a failure, and it does not change the state of the breaker. OathID writes
  a warning to the log for each such response.
- **Traces.** Open Jaeger at <http://localhost:16686>, select the service `oathid`,
  and click **Find Traces**.
- **Logs.** Show the request lines of oathid:

  ```bash
  docker compose logs oathid
  ```

  Copy a `trace_id` from a log line, and search for it in Jaeger.

## 4. Use the Grafana dashboard

The dashboard is in `deploy/observability/grafana/oathid-dashboard.json`. The stack
does not include Grafana, because Grafana uses the AGPL-3.0 license. In your own
Grafana:

1. Add a Prometheus data source with the URL of your Prometheus.
2. Open **Dashboards**, then **New**, then **Import**.
3. Upload `oathid-dashboard.json`, and select the Prometheus data source.

The dashboard has these panels:

- The request rate, the 5xx ratio and the p95 latency of each route
- The flow steps by result, and the risk decisions by action and cause
- The tokens by grant, the outbox and the database pool

## Production use

- Scrape the admin listener only from the private network. Do not publish port 8081
  on the internet.
- Send the spans to your own collector with `OTEL_EXPORTER_OTLP_ENDPOINT`. The
  standard variables `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES` and
  `OTEL_TRACES_SAMPLER` also apply.
- Change the thresholds of the alert rules for the traffic of your install.
