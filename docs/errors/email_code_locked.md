# email_code_locked

| Item | Value |
|---|---|
| HTTP status | 429 |
| Title | Too many incorrect codes for this email address. Sign in with a passkey, or try again after some time. |
| Type | `https://docs.oathid.dev/errors/email_code_locked` |

## Meaning

The risk engine stopped the email codes for this email address after too many incorrect codes (cause code `code_guessing`). The lock applies only to email codes. A sign-in with a passkey stays possible. The response is the same for a known and an unknown email address.

## Causes

- Too many incorrect codes for the email address in the lock window (default: 5 codes in 15 minutes).
- An attacker tried to guess the codes.

## What to do

- Sign in with a passkey.
- Wait for the time in the `Retry-After` header, then ask for a new code.
- An administrator can remove the lock with `POST /admin/v1/tenants/{t}/identities/{i}/unlock`.
