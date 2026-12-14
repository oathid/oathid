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
- Too many requests from one IP address (cause code `ip_velocity`).
- Too many different identifiers from one IP address (cause code `ip_identifiers`).
- Too many incorrect email codes from one IP address or network (cause code `code_guessing`). The block applies only to the code submits and the resends of a code from that source. Other sources stay possible for the same identifier. A known device (a browser with a valid device cookie of the identity of the address) uses its own counters, and the block of its source does not stop it.
- Too many incorrect passwords from one IP address or network (cause code `password_guessing`). Incorrect passwords for too many different identifiers from one IP address or network (cause code `password_spraying`). The block applies only to the password submits from that source. The other methods stay possible. A known device uses its own counters, as for the email codes.

## What to do

- Wait for the time in the `Retry-After` header, then try again.
- To prevent this error, read the `RateLimit` header and send fewer requests when the
  available quota `a` is low.
- An administrator can read the audit events with the action `risk.decision`.
