- The Flow API, the OAuth endpoints (not discovery and JWKS) and the Admin API have
  rate limits that do not change at runtime. Each response of these endpoints, except
  a 3xx response, has the headers `RateLimit-Policy` and `RateLimit` of the IETF draft
  `draft-ietf-httpapi-ratelimit-headers-12`, for example `"flow";q=300;w=60` and
  `"flow";a=299;w=60`. A request over the quota gets `429` with `Retry-After`, `a=0`
  and the code `rate_limited`. The token, userinfo and revocation endpoints send an
  OAuth error. The other endpoints send a problem. The headers never give the
  thresholds of the risk engine.
- The default window of the rate limits is 60 seconds. For each tenant and client
  address, the default quota is 300 requests for the Flow API and 600 requests for the
  OAuth endpoints. For each API key, the default quota of the Admin API is 1200
  requests. The limits apply after the upgrade. The variables `OATHID_RATE_LIMIT_FLOW`,
  `OATHID_RATE_LIMIT_OAUTH`, `OATHID_RATE_LIMIT_ADMIN` and `OATHID_RATE_LIMIT_WINDOW`
  change them. A quota of 0 removes a limit. Each api process has its own counters.
  The guide `docs/how-to/rate-limits.md` gives the details.
