# rate_limited

| Item | Value |
|---|---|
| HTTP status | 429 |
| Title | Too many requests. Try again after some time. |
| Type | `https://docs.oathid.dev/errors/rate_limited` |

## Meaning

A rate limit or the risk engine stopped the request. The risk engine writes the cause codes to the audit event of the decision.

## Causes

- The client sent more requests than the quota of a rate limit. Then the
  `RateLimit` header has `a=0`. The [rate limit guide](../how-to/rate-limits.md) gives
  the limits.
- Too many requests from one IP address.
- Too many attempts for one identifier.
- Too many incorrect codes. The risk engine locked the identity.

## What to do

- Wait for the time in the `Retry-After` header, then try again.
- To prevent this error, read the `RateLimit` header and send fewer requests when the
  available quota `a` is low.
- An administrator can read the audit events with the action `risk.decision`.
- An administrator can remove a lock with `POST /admin/v1/tenants/{t}/identities/{i}/unlock`.
