# email_code_locked

| Item | Value |
|---|---|
| HTTP status | 429 |
| Title | Too many incorrect codes for this email address. Sign in with a passkey, or try again after some time. |
| Type | `https://docs.oathid.dev/errors/email_code_locked` |

## Status

The releases with the source block of issue #14 do not send this problem. `CHANGELOG.md` gives the first of these releases. The code stays in the contract, because UIs of earlier releases know it. A UI must continue to show it correctly.

## Meaning

In earlier releases, the risk engine locked the email codes of an email address after too many incorrect codes (cause code `code_guessing`). Anybody who knew the address could start this lock. Thus the risk engine of the releases with the source block does not lock an identifier (record 0023):

- An email code stops after 5 incorrect tries. Then the flow has the state `failed`.
- After 3 incorrect codes for an email address, the next code submits for that address get a delay.
- After too many incorrect codes from one IP address or network, the risk engine blocks the email codes of that source with the problem [`rate_limited`](rate_limited.md). Other sources stay possible for the same address.

## Causes

- A server of an earlier release sent the response.

## What to do

- Sign in with a passkey.
- Wait for the time in the `Retry-After` header, then get a new code.
- An administrator can remove a lock that an earlier release set with `POST /admin/v1/tenants/{t}/identities/{i}/unlock`.
