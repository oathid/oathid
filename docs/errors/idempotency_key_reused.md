# idempotency_key_reused

| Item | Value |
|---|---|
| HTTP status | 422 |
| Title | The idempotency key was used with a different request. |
| Type | `https://docs.oathid.dev/errors/idempotency_key_reused` |

## Meaning

For 24 hours, OathID keeps the first response for each `Idempotency-Key`. A request with the same key and a different body is not permitted.

## Causes

- The client used the same key for two different requests.

## What to do

- Use a new key for each new request.
- Use the same key only to send the same request again.
