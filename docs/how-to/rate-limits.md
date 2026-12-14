# Set the rate limits

OathID has two protections against too many requests:

- **Rate limits.** Each client can send a quota of requests in a window. The rate
  limits do not change at runtime. This guide tells you how to set them.
- **The risk engine.** It evaluates each flow step and each token refresh. It can
  delay or block a request. Each tenant has its risk policy: use
  `PUT /admin/v1/tenants/{tenant_id}/risk-policy`.

## The rate limits

| Policy | Endpoints | Quota for each | Default quota | Variable |
|---|---|---|---|---|
| `flow` | The Flow API (`/v1/*`) | Tenant and client address | 300 | `OATHID_RATE_LIMIT_FLOW` |
| `oauth` | `/oauth2/authorize`, `/oauth2/token`, `/oauth2/userinfo`, `/oauth2/revoke`, `/oauth2/end_session` | Tenant and client address | 600 | `OATHID_RATE_LIMIT_OAUTH` |
| `admin` | The Admin API (`/admin/v1/*`) | API key | 1200 | `OATHID_RATE_LIMIT_ADMIN` |

All quotas use the same window: `OATHID_RATE_LIMIT_WINDOW`, in seconds. The default
is 60. The permitted values are from 1 to 86400.

- The client address is the address that OathID finds from the peer address and from
  `X-Forwarded-For`, as the risk engine does. OathID reads `X-Forwarded-For` only if
  the peer is in `OATHID_TRUSTED_PROXIES` ([trusted proxies](trusted-proxies.md)).
  For an IPv6 address, OathID uses the /64 prefix.
- The window of a client starts with its first request. At the end of the window, the
  client has its full quota again.
- A request without a valid API key (`401`) does not use a quota of the Admin API.
- Each process keeps the windows of at most 100,000 client keys for each policy. If
  more new clients send requests in one window, these new clients share one quota
  until the end of the window. The log of the process then has the warning "the rate
  limiter is full".
- These endpoints have no rate limit: the health endpoints, `/metrics`, the
  discovery document and the JWKS.

## Change a limit

1. Set the variables in the environment of each process with the role `api` or `all`:

   ```bash
   export OATHID_RATE_LIMIT_FLOW=600
   export OATHID_RATE_LIMIT_WINDOW=60
   oathid serve --role=api
   ```

2. Restart the process. The limits do not change at runtime.

If a value is not a correct integer, the process does not start and shows an error.

To remove one limit, set its quota to `0`. Then the responses of its endpoints do not
have the `RateLimit` headers. Do this only if a different system, for example an API
gateway, applies a limit.

A confidential client sends all its token requests from the address of its server. If
many persons sign in through one server, set a higher `oauth` quota.

On a development computer, all the requests of the browser and of the test tools come
from one address. Your tests can send more than 300 Flow API requests in one minute.
Then, in the test environment only, set a higher `flow` quota or set it to `0`.

## More than one api process

Each api process keeps its counters in its memory. The processes do not share them.
Thus, with three api processes behind a load balancer, one client can send up to three
times the quota. The headers give the limit of the process that sent the response.

## The headers

OathID sends the header fields of the IETF draft
`draft-ietf-httpapi-ratelimit-headers-12` in each response of an endpoint with a
rate limit:

```http
RateLimit-Policy: "flow";q=300;w=60
RateLimit: "flow";a=299;w=60
```

| Field | Parameter | Meaning |
|---|---|---|
| `RateLimit-Policy` | `q` | The quota: the number of requests in one window |
| `RateLimit-Policy` | `w` | The window, in seconds |
| `RateLimit` | `a` | The available quota: the number of requests that stay in the current window |
| `RateLimit` | `w` | The effective window: the number of seconds to the end of the current window |

A request over the quota gets this response, with the problem
[`rate_limited`](../errors/rate_limited.md):

```http
HTTP/1.1 429 Too Many Requests
Content-Type: application/problem+json
Retry-After: 42
RateLimit-Policy: "flow";q=300;w=60
RateLimit: "flow";a=0;w=42
```

The token, userinfo and revocation endpoints send an OAuth error (RFC 6749, section
5.2) in place of the problem, with the same headers:

```json
{"error": "rate_limited", "error_description": "Too many requests. Try again after some time."}
```

A 3xx response does not have the headers, for example `304` of `GET /v1/theme` or a
redirect of the authorize endpoint. The request uses the quota.

The first-party UIs can read the headers: the CORS headers of the public listener
expose `RateLimit`, `RateLimit-Policy` and `Retry-After` to the allowed origins.

## The risk engine and the headers

The risk engine can also refuse a request with `429`, the problem `rate_limited` and
`Retry-After`. The headers never give the thresholds of the risk engine, and its
decisions do not change the values of the headers. Thus a client can get `429` when
`a` is more than 0. Always obey `Retry-After`.
