# rate_limited

| Item | Value |
|---|---|
| HTTP status | 429 |
| Title | Too many requests. Try again after some time. |
| Type | `https://docs.oathid.dev/errors/rate_limited` |

## Meaning

The risk engine or a rate limit stopped the request. The risk engine writes the cause codes to the audit event of the decision.

## Causes

- Too many requests from one IP address (cause code `ip_velocity`).
- Too many different identifiers from one IP address (cause code `ip_identifiers`).
- Too many incorrect email codes from one IP address or network (cause code `code_guessing`). The block applies only to the code submits and the resends of a code from that source. Other sources stay possible for the same identifier.

## What to do

- Wait for the time in the `Retry-After` header, then try again.
- An administrator can read the audit events with the action `risk.decision`.
