# unauthenticated

| Item | Value |
|---|---|
| HTTP status | 401 |
| Title | The request has no valid credentials. |
| Type | `https://docs.oathid.dev/errors/unauthenticated` |

## Meaning

The request has no credentials, or the credentials are not valid. For the Flow API, the request has no active session. For the Admin API, the API key is missing, not known or revoked.

## Causes

- The `Authorization` header is missing.
- The API key is revoked.
- The session expired or was revoked.

## What to do

- Send a valid API key in the header `Authorization: Bearer oak_...`.
- For the Flow API, sign in again.
