# csrf_invalid

| Item | Value |
|---|---|
| HTTP status | 403 |
| Title | The CSRF token of the flow is missing or not correct. |
| Type | `https://docs.oathid.dev/errors/csrf_invalid` |

## Meaning

In browser mode, each submit must send the `csrf_token` of the flow in the `X-OathID-CSRF` header.

In browser mode, `DELETE /v1/session` and `DELETE /v1/sessions/{session_id}` must send
the `csrf_token` of the session (from `GET /v1/session`) in the `X-OathID-CSRF` header.

## Causes

- The header `X-OathID-CSRF` is missing.
- The value is not the `csrf_token` of this flow, or not the `csrf_token` of the
  session of the cookie.

## What to do

- Read the flow, and send its `csrf_token` in the `X-OathID-CSRF` header.
- For a session request, read `GET /v1/session`, and send its `csrf_token` in the
  `X-OathID-CSRF` header.
