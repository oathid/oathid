# rate_limited

| Item | Value |
|---|---|
| HTTP status | 429 |
| Title | Too many requests. Try again after some time. |
| Type | `https://docs.oathid.dev/errors/rate_limited` |

## Meaning

The risk engine or a rate limit stopped the request. The risk engine writes the cause codes to the audit event of the decision.

## Causes

- Too many requests from one IP address.
- Too many attempts for one identifier.
- Too many incorrect codes. The risk engine locked the identity.

## What to do

- Wait for the time in the `Retry-After` header, then try again.
- An administrator can read the audit events with the action `risk.decision`.
- An administrator can remove a lock with `POST /admin/v1/tenants/{t}/identities/{i}/unlock`.
